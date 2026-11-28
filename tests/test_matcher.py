#!/usr/bin/env python3
"""Table-driven tests for the shared SOCKS5 control-message matcher.

The matcher in bpf/s0cks5_match.h is plain C, so it is compiled here as a
host program and fed hand-written payloads.  The point is to pin down the
boundary between "a SOCKS5 control message" and "anything else that happens
to start with the same byte" - TLS records in particular, since that is what
broke HTTPS through the router.

Run with `python3 tests/test_matcher.py` or `make check`.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEADER = ROOT / "bpf" / "s0cks5_match.h"

# Compiled once per run; prints one line per case as "name kind len".
DRIVER = r"""
#include <stdio.h>
#include <string.h>
#include "s0cks5_match.h"

static unsigned char buf[S0_HDR_LEN];

static void run(const char *name, const char *hex, unsigned int avail, int c2s, int second)
{
	unsigned int n = 0;
	const char *p = hex;
	struct s0_match m;

	memset(buf, 0, sizeof(buf));
	for (; p[0] && p[1] && n < S0_HDR_LEN; p += 2)
		sscanf(p, "%2hhx", &buf[n++]);
	/* The caller states how many bytes are really present. */
	m = c2s ? s0_match_c2s(buf, avail, second) : s0_match_s2c(buf, avail, second);
	printf("%s %u %u\n", name, m.kind, m.len);
}

int main(void)
{
"""  # cases are appended here

DRIVER_TAIL = r"""
	return 0;
}
"""

C2S_GREETING = "050100"
C2S_REQUEST_DOMAIN = "050100030b6578616d706c652e636f6d0050"
C2S_REQUEST_IPV4 = "05010001000000000050"
S2C_METHOD = "1600"
S2C_REPLY_DOMAIN = "160000030b6578616d706c652e636f6d0050"
S2C_REPLY_IPV6 = (
    "16000004" + "24" + "02d0c0001326900000" + "0000" + "0000" + "0001" + "0022"
)

TL_SERVER_HELLO = "16030300da020000d6000144"
TL_CLIENT_HELLO = "16030100c9010000c5030300"
TL_NEW_SESSION_TICKET = "16030300251000002120baab"
HTTP_GET = "474554202f20485454502f312e310d0a"
HTTP_RESPONSE = "485454502f312e3020323030204f4b0d0a"

# A 255-byte domain is the longest legal SOCKS5 address, giving a 262-byte
# message.  It does not fit in a byte, which is why the length fields are u16.
LONG_DOMAIN = "05010003ff" + ("61" * 255) + "0050"
LONG_DOMAIN_LEN = 4 + 1 + 255 + 2

# (name, payload, avail, c2s, second, expected_kind, expected_len)
CASES = [
    # --- client -> server ---
    ("greeting/no-auth", C2S_GREETING, 3, 1, 0, "GREETING", 3),
    ("greeting/eight-methods", "0508" + "00" * 8, 10, 1, 0, "GREETING", 10),
    ("greeting/pipelined-with-request", C2S_GREETING + C2S_REQUEST_DOMAIN,
     len(C2S_GREETING + C2S_REQUEST_DOMAIN), 1, 0, "GREETING", 3),
    ("greeting/truncated", "050100", 2, 1, 0, "NONE", 0),
    ("greeting/methods-zero", "0500", 2, 1, 0, "NONE", 0),
    ("greeting/too-many-methods", "0509" + "00" * 9, 11, 1, 0, "NONE", 0),
    ("request/domain", C2S_REQUEST_DOMAIN, 18, 1, 1, "REQUEST", 18),
    ("request/ipv4", C2S_REQUEST_IPV4, 10, 1, 1, "REQUEST", 10),
    ("request/ipv6", "05010004" + "00" * 16 + "0050", 22, 1, 1, "REQUEST", 22),
    ("request/split-domain-len", C2S_REQUEST_DOMAIN, 4, 1, 1, "NONE", 0),
    ("request/wrong-cmd", "050200030b6578", 7, 1, 1, "NONE", 0),
    ("request/wrong-rsv", "050101030b6578", 7, 1, 1, "NONE", 0),
    ("request/bad-atyp", "05010005" + "00000000" + "0050", 10, 1, 1, "NONE", 0),
    ("request/zero-domain-len", "0501000300" + "0050", 7, 1, 1, "NONE", 0),
    ("request/short-by-one", C2S_REQUEST_DOMAIN, 17, 1, 1, "NONE", 0),
    ("request/max-domain-255", LONG_DOMAIN, LONG_DOMAIN_LEN, 1, 1,
     "REQUEST", LONG_DOMAIN_LEN),
    ("request/max-domain-truncated", LONG_DOMAIN, LONG_DOMAIN_LEN - 1, 1, 1,
     "NONE", 0),
    ("request/with-pipelined-data", C2S_REQUEST_DOMAIN + "GET / HTTP",
     len(C2S_REQUEST_DOMAIN + "GET / HTTP"), 1, 1, "REQUEST", 18),
    ("c2s/version-16-as-greeting", "160100", 3, 1, 0, "NONE", 0),

    # --- server -> client ---
    ("method/no-auth", S2C_METHOD, 2, 0, 0, "METHOD", 2),
    ("method/rejected-all", "16ff", 2, 0, 0, "METHOD", 2),
    ("method/other-code", "1601", 2, 0, 0, "NONE", 0),
    ("method/truncated", S2C_METHOD, 1, 0, 0, "NONE", 0),
    ("reply/domain", S2C_REPLY_DOMAIN, 18, 0, 1, "REPLY", 18),
    ("reply/ipv6", S2C_REPLY_IPV6, 22, 0, 1, "REPLY", 22),
    ("reply/bad-rep", "160900030b65", 7, 0, 1, "NONE", 0),
    ("reply/rsv-not-zero", "160001030b656e6f0050", 11, 0, 1, "NONE", 0),
    ("reply/short-by-one", S2C_REPLY_DOMAIN, 17, 0, 1, "NONE", 0),

    # --- TLS and HTTP must never be touched ---
    ("tls/server-hello", TL_SERVER_HELLO, 10, 0, 0, "NONE", 0),
    ("tls/server-hello-as-reply", TL_SERVER_HELLO, 10, 0, 1, "NONE", 0),
    ("tls/client-hello", TL_CLIENT_HELLO, 10, 1, 0, "NONE", 0),
    ("tls/client-hello-as-request", TL_CLIENT_HELLO, 10, 1, 1, "NONE", 0),
    ("tls/new-session-ticket", TL_NEW_SESSION_TICKET, 10, 0, 1, "NONE", 0),
    ("tls/app-data-1603", "1603030010" + "00" * 16, 10, 0, 0, "NONE", 0),
    ("http/request", HTTP_GET, 10, 1, 0, "NONE", 0),
    ("http/response", HTTP_RESPONSE, 10, 0, 0, "NONE", 0),
    ("http/response-as-reply", HTTP_RESPONSE, 10, 0, 1, "NONE", 0),

    # --- degenerate payloads ---
    ("empty", "", 0, 1, 0, "NONE", 0),
    ("single-byte-05", "05", 1, 1, 0, "NONE", 0),
    ("single-byte-16", "16", 1, 0, 0, "NONE", 0),
]


def build(driver: str) -> pathlib.Path:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        raise SystemExit("no C compiler found (cc/clang/gcc)")

    workdir = pathlib.Path(tempfile.mkdtemp(prefix="s0cks5-matcher-"))
    src = workdir / "driver.c"
    exe = workdir / "driver"

    calls = []
    for name, payload, avail, c2s, second, _, _ in CASES:
        calls.append(
            f'\trun("{name}", "{payload}", {avail}, {c2s}, {second});'
        )
    src.write_text(driver + "\n".join(calls) + DRIVER_TAIL)
    subprocess.run(
        [cc, "-std=c99", "-Wall", "-Wextra", "-Werror", "-O1",
         "-I", str(HEADER.parent), "-o", str(exe), str(src)],
        check=True,
    )
    return exe


def main() -> int:
    exe = build(DRIVER)
    out = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
    shutil.rmtree(exe.parent, ignore_errors=True)

    kinds = {
        "NONE": 0, "GREETING": 1, "REQUEST": 2, "METHOD": 3, "REPLY": 4,
    }
    seen = {}
    for line in out.stdout.splitlines():
        name, kind, length = line.rsplit(" ", 2)
        seen[name] = (int(kind), int(length))

    failures = 0
    for case in CASES:
        name, _, _, _, _, want_kind, want_len = case
        got_kind, got_len = seen.get(name, (-1, -1))
        if got_kind != kinds[want_kind] or got_len != want_len:
            failures += 1
            got_name = next(
                (k for k, v in kinds.items() if v == got_kind), f"?{got_kind}"
            )
            print(
                f"FAIL {name}: expected {want_kind}/{want_len}, "
                f"got {got_name}/{got_len}",
                file=sys.stderr,
            )

    total = len(CASES)
    if failures:
        print(f"{failures}/{total} matcher cases failed", file=sys.stderr)
        return 1
    print(f"{total} matcher cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
