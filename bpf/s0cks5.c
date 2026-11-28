// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
/*
 * s0cks5 - a deliberately "incorrect" SOCKS5 handshake on the wire.
 *
 * The tc program sits on the router's uplink.  For connections to the
 * configured SOCKS5 server it rewrites the version byte of the two client
 * control messages and the two server control messages:
 *
 *   client -> server      05 NN ...      ->   16 NN ...
 *   client -> server      05 01 00 ...   ->   16 01 00 ...
 *   server -> client      16 00 ...      ->   05 00 ...
 *                         16 REP 00 ...  ->   05 REP 00 ...
 *
 * Classification lives in s0cks5_match.h, shared with the host-side tests.
 * It is structural rather than a version-byte test: TLS handshake records
 * start with the same 0x16, so only a payload that parses as a complete
 * SOCKS5 control message is rewritten.
 *
 * Only the version byte changes, so the rewrite is length preserving and TCP
 * sequence/ack numbers never move.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "s0cks5_match.h"

#ifndef SERVER_IP
#error "SERVER_IP must be defined in host byte order, e.g. -DSERVER_IP=0x2d87a2cf"
#endif

#ifndef SERVER_PORT
#define SERVER_PORT 1080
#endif

#define CONTROL_MSGS 2

struct flow_key {
	__be32 saddr;
	__be32 daddr;
	__be16 sport;
	__be16 dport;
	__u16 pad;
};

struct flow_state {
	__u8 c2s; /* client control messages already rewritten, max 2 */
	__u8 s2c; /* server control messages already rewritten, max 2 */
	__u8 pad[2];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} flows SEC(".maps");

static __always_inline int matches_server(__be32 addr, __be16 port)
{
	return addr == bpf_htonl(SERVER_IP) && port == bpf_htons(SERVER_PORT);
}

/*
 * Load up to S0_HDR_LEN payload bytes into b, which the caller has zeroed.
 * The verifier rejects a variable-size read, so this picks a constant size
 * from a short ladder instead.  Bytes past `avail` stay zero, and every
 * classifier rejects a message that does not fit in `avail` anyway.
 */
static __always_inline int load_prefix(struct __sk_buff *skb, __u32 base,
				       __u32 avail, __u8 *b)
{
	if (avail >= 8) {
		if (bpf_skb_load_bytes(skb, base, b, 8) < 0)
			return 0;
	} else if (avail >= 6) {
		if (bpf_skb_load_bytes(skb, base, b, 6) < 0)
			return 0;
	} else if (avail >= 4) {
		if (bpf_skb_load_bytes(skb, base, b, 4) < 0)
			return 0;
	} else if (avail >= 2) {
		if (bpf_skb_load_bytes(skb, base, b, 2) < 0)
			return 0;
	} else {
		return 0;
	}
	return 1;
}

/*
 * Rewrite the version byte of one control message at poff+off.
 * Returns the message length, or 0 when the payload there is not a control
 * message.
 */
static __always_inline __u32 rewrite_one(struct __sk_buff *skb, __u32 poff,
					 __u32 avail, __u32 off, __u32 l4off,
					 int c2s, int second)
{
	__u32 base = poff + off;
	__u8 b[S0_HDR_LEN] = {};
	struct s0_match m;
	__u8 from, to;
	__u16 old, new;

	if (!load_prefix(skb, base, avail, b))
		return 0;

	m = c2s ? s0_match_c2s(b, avail, second)
		: s0_match_s2c(b, avail, second);
	if (m.kind == S0_KIND_NONE)
		return 0;

	from = c2s ? 0x05 : 0x16;
	to = c2s ? 0x16 : 0x05;

	/* bpf_l4_csum_replace() wants the word as the CPU reads it. */
	old = bpf_ntohs((__u16)((__u16)(from << 8) | b[1]));
	new = bpf_ntohs((__u16)((__u16)(to << 8) | b[1]));

	if (bpf_skb_store_bytes(skb, base, &to, 1, 0) < 0)
		return 0;
	bpf_l4_csum_replace(skb, l4off + __builtin_offsetof(struct tcphdr, check),
			    old, new, 2);

	return m.len;
}

SEC("tc")
int s0cks5_mutate(struct __sk_buff *skb)
{
	struct ethhdr eth;
	__be16 proto;
	__u32 l3off = sizeof(eth);

	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return TC_ACT_OK;

	proto = eth.h_proto;
	if (proto == bpf_htons(ETH_P_8021Q)) {
		struct vlan_hdr {
			__be16 tci;
			__be16 encap_proto;
		} vh;

		if (bpf_skb_load_bytes(skb, l3off, &vh, sizeof(vh)) < 0)
			return TC_ACT_OK;
		proto = vh.encap_proto;
		l3off += sizeof(vh);
	}

	if (proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;

	struct iphdr ip;
	if (bpf_skb_load_bytes(skb, l3off, &ip, sizeof(ip)) < 0)
		return TC_ACT_OK;
	if (ip.version != 4 || ip.protocol != IPPROTO_TCP)
		return TC_ACT_OK;

	__u32 ihl = (__u32)ip.ihl * 4;
	if (ihl < sizeof(ip))
		return TC_ACT_OK;

	__u32 l4off = l3off + ihl;
	struct tcphdr tcp;
	if (bpf_skb_load_bytes(skb, l4off, &tcp, sizeof(tcp)) < 0)
		return TC_ACT_OK;
	if (tcp.doff < 5)
		return TC_ACT_OK;

	__u32 poff = l4off + (__u32)tcp.doff * 4;
	if (poff >= skb->len)
		return TC_ACT_OK;

	__u32 plen = skb->len - poff;
	if (plen < 2)
		return TC_ACT_OK;

	int c2s;
	if (matches_server(ip.daddr, tcp.dest))
		c2s = 1;
	else if (matches_server(ip.saddr, tcp.source))
		c2s = 0;
	else
		return TC_ACT_OK;

	struct flow_key key = {
		.saddr = ip.saddr,
		.daddr = ip.daddr,
		.sport = tcp.source,
		.dport = tcp.dest,
	};

	if (tcp.syn) {
		struct flow_state zero = {};

		bpf_map_update_elem(&flows, &key, &zero, BPF_ANY);
		return TC_ACT_OK;
	}
	if (tcp.rst || tcp.fin) {
		bpf_map_delete_elem(&flows, &key);
		return TC_ACT_OK;
	}

	struct flow_state *st = bpf_map_lookup_elem(&flows, &key);
	if (!st) {
		struct flow_state zero = {};

		bpf_map_update_elem(&flows, &key, &zero, BPF_ANY);
		st = bpf_map_lookup_elem(&flows, &key);
		if (!st)
			return TC_ACT_OK;
	}

	__u8 done = c2s ? st->c2s : st->s2c;
	__u32 off = 0, len;

	/*
	 * At most two control messages per direction, in order: greeting then
	 * request, method selection then reply.  "second" follows the running
	 * count, so a message split into its own segment is still typed right.
	 */
	if (done < CONTROL_MSGS) {
		len = rewrite_one(skb, poff, plen, off, l4off, c2s, done >= 1);
		if (len) {
			off += len;
			done++;
			if (c2s)
				st->c2s = done;
			else
				st->s2c = done;
		}
	}

	if (done >= CONTROL_MSGS || off >= plen)
		return TC_ACT_OK;

	len = rewrite_one(skb, poff, plen - off, off, l4off, c2s, 1);
	if (len) {
		done++;
		if (c2s)
			st->c2s = done;
		else
			st->s2c = done;
	}

	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
