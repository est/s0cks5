# s0cks5

Counterfeit `SOCKS5` for the convenience.

Standard SOCKS5 with the `05` version byte swapped for `16` on the wire. A tc/eBPF
program on the router/client rewrites it in both directions; the server speaks the
mutated form directly.

## Wire

```
client → server   05 ...  →  16 ...   greeting and request
server → client   05 ...  →  16 ...   method reply and reply
```

Length-preserving, first two control messages per direction only, so TCP
sequence numbers never move.

A payload is only rewritten when it parses as a complete SOCKS5 control
message. A bare "first byte is 0x16" check is not enough: TLS handshake
records start with that same byte, and rewriting them breaks every HTTPS
connection.

```
client → router (tc/eBPF) → server
```

## Dependencies

- Router: `tc-bpf kmod-sched-core kmod-sched-bpf` (`scripts/openwrt-setup.sh`)
- Build host: Linux with clang, llvm, libbpf-dev
- Server: Python 3 stdlib. Router endpoint: `socat` or nftables (`kmod-nft-nat`)

## Build and attach

```sh
SERVER_IP=<server-ip> SERVER_PORT=1080 make
scp build/s0cks5.o scripts/openwrt-bpf* root@<router>:
ssh root@<router> 'sh ./openwrt-bpf-install.sh'
```

The installer puts the attach in a procd service (`s0cks5-bpf`, enabled at
boot) plus an `ifup` hook, so a reboot or link flap re-attaches the filter. It
owns one tc preference (`PREF`, default 49200) and never tears down `clsact`,
so other `bpf` filters on the device survive. `DEV` (default `wan`) is the
interface carrying the client traffic; on a bridge the uplink port, not
`br-lan`. `BPF_TARGET=bpfeb` for big-endian targets.

Detach with `/etc/init.d/s0cks5-bpf stop`, re-attach with `start`.

The server IP and port are compiled in. Change them and rebuild:

```sh
SERVER_IP=<server-ip> ROUTER=root@<router> ./scripts/redeploy-openwrt.sh wan
```

`SKIP_BUILD=1` reuses the existing object. `scripts/openwrt-attach.sh` is the
one-shot variant without the boot service.

## Server

```sh
python3 server/mutated_socks5.py --bind 0.0.0.0 --port 1080 -v
```

`--allow` / `--allow-file` restricts source CIDRs (SIGHUP reloads). Without
one it is an open proxy. Everything else is in `--help`.

Defaults assume a NATed client population: 256 concurrent connections per
source address, no per-IP rate limit, and a 10 second ban after 3 bad
handshakes. Behind the router every downstream host shares one source
address, and a single busy page can open well over a hundred connections
through it, so the per-IP limits have to be loose. Set them with
`--max-per-ip`, `--rate` and `--ban-time` if this runs in front of a single
client instead. A peer that closes before finishing the handshake is not
counted as a probe.

## Tests

```sh
make check
```

Compiles the server and runs the matcher unit tests in
`tests/test_matcher.py`. The matcher (`bpf/s0cks5_match.h`) is shared by the
eBPF program and the tests, so the boundary between SOCKS5 control messages
and TLS/HTTP payloads is pinned on every change.

## Router as the endpoint

`socat` (`scripts/openwrt-forward-*`) or kernel DNAT (`scripts/openwrt-nat-*`).
Copy the set to the router and run the installer; both take `SERVER_IP`,
`SERVER_PORT`, `LISTEN_ADDR`, `LISTEN_PORT`. Clients use `LISTEN_ADDR:LISTEN_PORT`;
the router → server leg is the one the eBPF mutates.

## Test

```sh
curl --socks5-hostname <router-ip>:1080 http://example.com/
python3 tests/mutated_client.py --proxy 127.0.0.1 --target example.com
```

On the server, `tcpdump -nn -X 'tcp port 1080'` should show `16 ...`, not
`05 01 00`.

## Caveats

- Simple counterfeit: no encryption, no auth, still fingerprintable.
- `CONNECT` only.
- A control message must arrive in one TCP segment: the rewrite works on a
  single packet, so a greeting or request split by the stack is left alone.
  Pipelining two messages into one segment is fine.
- No allowlist means an open proxy; firewall it.

## License

GPL-3.0. The eBPF object is `GPL-2.0-only OR GPL-3.0-only`.
