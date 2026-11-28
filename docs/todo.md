# TODO

Ideas that are deliberately not done yet, roughly by value. Nothing here is
required for the current setup to work.

## Reliability / fail-safe

- **Watchdog for the eBPF attach.** The filter has silently disappeared once.
  Boot service and the `ifup` hook cover reboot and link flaps, but not
  "vanished while running". A small procd-respawned loop that checks
  `tc filter show` every 30s and re-attaches would self-heal that.

- **Say it loudly when the filter is gone.** If eBPF is detached, the client's
  `05` reaches the server unmutated. Today that looks like a bad handshake →
  counts toward the ban → the router's whole address is blocked. Better: on a
  `05` greeting that otherwise parses fine, log CRITICAL "eBPF probably
  detached", reset, but do not count it toward a ban. One bug then costs new
  connections instead of minutes of full outage.

- **Retransmitted control messages are not rewritten.** The old code tracked
  `last_seq` and re-rewrote a retransmit of the same message; the structural
  matcher only matches per segment. Losing the handshake segment and
  retransmitting would send a plain `05`. Low probability (a few bytes), but
  weak links can hit it. Fix by keeping `last_seq` per direction and
  re-applying the same rewrite when the seq repeats, without advancing the
  count.

- **`scripts/diagnose.sh`.** Fold the manual checks into one command: clsact
  present, filter attached, object md5, a local mutated handshake, and a hint
  to check the server log.

## Less rebuild friction

- **Put SERVER_IP/PORT in a BPF map.** Today a new VPS means rebuild and
  re-upload. An array map written by a tiny loader (or `bpftool map update`)
  would decouple the object from the address, and would allow several server
  IPs for failover.

## Stealth

- **Keyed version byte.** `16` is a fixed constant; one DPI rule kills it. Make
  the version byte `0x10 | tag`, with the tag derived from a shared secret and
  the connection tuple, validated by server and eBPF. Still a one-byte,
  length-preserving change, but the wire byte becomes unpredictable, and it
  gives a weak check against scanning. SipHash fits in eBPF.

- **Look like a real TLS record.** Turning `16 01 00` into `16 03 01` needs a
  length change, so this is a v2 design. Not soon.

## Coverage

- **IPv6 server address.** Only IPv4 is matched; a v6-only VPS would need the
  v6 path in `matches_server`.

## Tests / CI

- **pcap replay integration test.** Unit tests cover the matcher. A small
  recorded capture (including a TLS handshake) replayed against the program
  would catch regressions end to end.

- **Userland build path.** `make bpf` cannot run on macOS (no Linux headers).
  A Dockerfile or an explicit "build on a Linux host" note would save hunting
  for a build machine next time.

- **Playwright smoke test in the repo.** Assert "zero failed requests" through
  the proxy. Closer to real use than checking a curl status code.

## Cleanup

- **`/root/setup-cli.sh` on the router is a hazard.** It still runs
  `tc filter add ... wg_obfs.o`, and deletes `br-lan` egress/ingress filters
  first. Running it by accident would re-attach the old program. Delete or
  rename it.
