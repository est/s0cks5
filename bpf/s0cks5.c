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
 * Direction is a compile-time constant: s0_run() is instantiated once per
 * section, so every "client side or server side" branch is folded away.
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

/*
 * A connection needs a handful of control messages at most, so a few thousand
 * entries are plenty.  65536 cost ~3.5MB of memlock per direction.
 */
#define MAX_FLOWS 8192

struct flow_key {
	__be32 saddr;
	__be32 daddr;
	__be16 sport;
	__be16 dport;
};

struct flow_state {
	__u32 last_seq;   /* segment seq of the last rewritten control message */
	__u16 len0;       /* length of the first message in that segment, 0 = none */
	__u16 len1;       /* length of the second, 0 = that segment held one */
	__u8 count;       /* control messages rewritten so far, max 2 */
	__u8 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_FLOWS);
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
 * from a short ladder instead.  Bytes past `avail` stay zero, and the
 * matcher rejects a message that does not fit in `avail` anyway.
 */
static __always_inline int load_prefix(struct __sk_buff *skb, __u32 base,
				       __u32 avail, __u8 *b)
{
	if (avail >= S0_HDR_LEN) {
		if (bpf_skb_load_bytes(skb, base, b, S0_HDR_LEN) < 0)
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
 * Flip the version byte at poff+off, without checking what is there.  Used
 * for retransmissions, where the bytes are known to be the same as the
 * segment already rewritten (same sequence number, so same payload).
 */
static __always_inline void flip_version(struct __sk_buff *skb, __u32 base,
					 __u32 l4off, const int c2s)
{
	__u8 b1, from, to;
	__u16 old, new;

	if (bpf_skb_load_bytes(skb, base + 1, &b1, 1) < 0)
		return;

	from = c2s ? 0x05 : 0x16;
	to = c2s ? 0x16 : 0x05;

	/* bpf_l4_csum_replace() wants the word as the CPU reads it. */
	old = bpf_ntohs((__u16)((__u16)(from << 8) | b1));
	new = bpf_ntohs((__u16)((__u16)(to << 8) | b1));

	if (bpf_skb_store_bytes(skb, base, &to, 1, 0) < 0)
		return;
	bpf_l4_csum_replace(skb, l4off + __builtin_offsetof(struct tcphdr, check),
			    old, new, 2);
}

/*
 * Rewrite the version byte of one control message at poff+off.
 * Returns the message length, or 0 when the payload there is not a control
 * message.
 */
static __always_inline __u32 rewrite_one(struct __sk_buff *skb, __u32 poff,
					 __u32 avail, __u32 off, __u32 l4off,
					 const int c2s, int second)
{
	__u32 base = poff + off;
	__u8 b[S0_HDR_LEN] = {};
	struct s0_match m;

	if (!load_prefix(skb, base, avail, b))
		return 0;

	m = c2s ? s0_match_c2s(b, avail, second)
		: s0_match_s2c(b, avail, second);
	if (m.kind == S0_KIND_NONE)
		return 0;

	flip_version(skb, base, l4off, c2s);

	return m.len;
}

/*
 * c2s is a compile-time constant: 1 on egress (towards the server), 0 on
 * ingress (back towards the client).
 */
static __always_inline int s0_run(struct __sk_buff *skb, const int c2s)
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

	/* One comparison: the direction already tells us which end to test. */
	if (c2s ? !matches_server(ip.daddr, tcp.dest)
		: !matches_server(ip.saddr, tcp.source))
		return TC_ACT_OK;

	struct flow_key key = {
		.saddr = ip.saddr,
		.daddr = ip.daddr,
		.sport = tcp.source,
		.dport = tcp.dest,
	};

	/* Setup and teardown carry no payload, and a SYN clears stale state. */
	if (tcp.syn) {
		struct flow_state zero = {};

		bpf_map_update_elem(&flows, &key, &zero, BPF_ANY);
		return TC_ACT_OK;
	}
	if (tcp.rst || tcp.fin) {
		bpf_map_delete_elem(&flows, &key);
		return TC_ACT_OK;
	}

	__u32 poff = l4off + (__u32)tcp.doff * 4;
	if (poff >= skb->len)
		return TC_ACT_OK;

	__u32 plen = skb->len - poff;
	if (plen < 2)
		return TC_ACT_OK;

	/*
	 * Most packets on a proxied flow are TLS application data or bulk
	 * payload.  One byte separates the candidates, so the map is only
	 * consulted for something that could be a control message.
	 */
	__u8 b0;

	if (bpf_skb_load_bytes(skb, poff, &b0, 1) < 0)
		return TC_ACT_OK;
	if (b0 != (c2s ? 0x05 : 0x16))
		return TC_ACT_OK;

	struct flow_state *st = bpf_map_lookup_elem(&flows, &key);
	__u8 count = 0;
	__u16 len0 = 0, len1 = 0;
	__u32 len;

	if (st) {
		count = st->count;
		len0 = st->len0;
		len1 = st->len1;
	}

	/*
	 * Retransmission: same sequence number, so the same bytes were already
	 * rewritten.  Flip the same offsets again without matching anything,
	 * which also keeps the counters untouched.
	 *
	 * Only the most recent segment is remembered, which is enough because
	 * SOCKS5 serialises the handshake: the client waits for the method
	 * selection before sending the request, so a retransmitted greeting is
	 * always the direction's latest segment when it happens.
	 */
	if (st && count > 0 && tcp.seq == st->last_seq) {
		if (len0 && len0 <= plen) {
			flip_version(skb, poff, l4off, c2s);
			if (len1 && (__u32)len0 + (__u32)len1 <= plen)
				flip_version(skb, poff + len0, l4off, c2s);
		}
		return TC_ACT_OK;
	}

	if (count >= CONTROL_MSGS)
		return TC_ACT_OK;

	/* Greeting then request, method selection then reply. */
	len = rewrite_one(skb, poff, plen, 0, l4off, c2s, count >= 1 ? 1 : 0);
	if (!len)
		return TC_ACT_OK;

	__u8 n = 1;
	__u16 second_len = 0;

	if (count + 1 < CONTROL_MSGS && len < plen) {
		second_len = (__u16)rewrite_one(skb, poff, plen - len, len,
						l4off, c2s, 1);
		if (second_len)
			n = 2;
	}

	struct flow_state next = {
		.last_seq = tcp.seq,
		.len0 = (__u16)len,
		.len1 = second_len,
		.count = count + n > CONTROL_MSGS ? CONTROL_MSGS : count + n,
	};

	if (st)
		*st = next;
	else
		bpf_map_update_elem(&flows, &key, &next, BPF_ANY);

	return TC_ACT_OK;
}

SEC("tc/egress")
int s0cks5_egress(struct __sk_buff *skb)
{
	return s0_run(skb, 1);
}

SEC("tc/ingress")
int s0cks5_ingress(struct __sk_buff *skb)
{
	return s0_run(skb, 0);
}

char _license[] SEC("license") = "GPL";
