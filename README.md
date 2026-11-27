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
scp build/s0cks5.o scripts/openwrt-attach.sh scripts/openwrt-detach.sh root@<router>:
ssh root@<router> 'sh ./openwrt-attach.sh wan ./s0cks5.o'
```

`wan` is whatever interface carries the client traffic; on a bridge that is
the uplink port, not `br-lan`. Detach with `sh ./openwrt-detach.sh wan`.
`BPF_TARGET=bpfeb` for big-endian targets.

The server IP and port are compiled in. Change them and rebuild:

```sh
SERVER_IP=<server-ip> ROUTER=root@<router> ./scripts/redeploy-openwrt.sh wan
```

`SKIP_BUILD=1` reuses the existing object.

## Server

```sh
python3 server/mutated_socks5.py --bind 0.0.0.0 --port 1080 -v
```

`--allow` / `--allow-file` restricts source CIDRs (SIGHUP reloads). Without
one it is an open proxy. Everything else is in `--help`.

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
- The first two payload bytes of each control message must arrive in one
  segment.
- No allowlist means an open proxy; firewall it.

## License

GPL-3.0. The eBPF object is `GPL-2.0-only OR GPL-3.0-only`.
