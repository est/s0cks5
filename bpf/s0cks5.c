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
 * Matching is structural, not just "first byte looks right".  A TLS handshake
 * record starts with the same 0x16, so a version-byte check alone corrupts
 * TLS streams; every candidate must parse as a complete SOCKS5 control
 * message (RSV byte, known ATYP, exact length).  Two messages coalesced into
 * one segment are handled: they are parsed back to back.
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

#ifndef SERVER_IP
#error "SERVER_IP must be defined in host byte order, e.g. -DSERVER_IP=0x2d87a2cf"
#endif

#ifndef SERVER_PORT
#define SERVER_PORT 1080
#endif

#define MAX_METHODS 8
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

/* Address field length for a fixed-size ATYP; 0 when it is the domain form. */
static __always_inline int addr_len(__u8 atyp, __u32 *alen)
{
	switch (atyp) {
	case 0x01: /* IPv4 */
		*alen = 4;
		return 1;
	case 0x04: /* IPv6 */
		*alen = 16;
		return 1;
	}
	return 0;
}

/* Load one payload byte; false when the byte is outside this segment. */
static __always_inline int load_byte(struct __sk_buff *skb, __u32 base,
				     __u32 avail, __u32 idx, __u8 *out)
{
	if (idx >= avail)
		return 0;
	return bpf_skb_load_bytes(skb, base + idx, out, 1) >= 0;
}

/*
 * Rewrite the version byte of one control message at poff+off.
 * Returns the message length, or 0 when the payload at that offset is not a
 * control message.
 */
static __always_inline __u32 rewrite_one(struct __sk_buff *skb, __u32 poff,
					 __u32 avail, __u32 off, __u32 l4off,
					 int c2s, int second)
{
	__u32 base = poff + off;
	__u8 b0, b1, b2, b3, b4, from, to;
	__u32 need, alen;
	__u16 old, new;

	if (avail < 2)
		return 0;
	if (!load_byte(skb, base, avail, 0, &b0) ||
	    !load_byte(skb, base, avail, 1, &b1))
		return 0;
	if (!load_byte(skb, base, avail, 2, &b2))
		b2 = 0;
	if (!load_byte(skb, base, avail, 3, &b3))
		b3 = 0;
	if (!load_byte(skb, base, avail, 4, &b4))
		b4 = 0;

	if (c2s) {
		if (b0 != 0x05)
			return 0;
		if (!second) {
			/* greeting: 05 NMETHODS methods[] */
			if (b1 == 0 || b1 > MAX_METHODS)
				return 0;
			need = 2 + (__u32)b1;
		} else {
			/* request: 05 CMD RSV ATYP addr port */
			if (avail < 4 || b1 != 0x01 || b2 != 0x00)
				return 0;
			if (b3 == 0x03) {
				if (avail < 5 || b4 == 0)
					return 0;
				alen = 1 + (__u32)b4;
			} else if (!addr_len(b3, &alen)) {
				return 0;
			}
			need = 4 + alen + 2;
		}
		from = 0x05;
		to = 0x16;
	} else {
		if (b0 != 0x16)
			return 0;
		if (!second) {
			/* method selection: 16 00 */
			if (b1 != 0x00)
				return 0;
			need = 2;
		} else {
			/* reply: 16 REP RSV ATYP addr port */
			if (avail < 4 || b1 > 0x08 || b2 != 0x00)
				return 0;
			if (b3 == 0x03) {
				if (avail < 5 || b4 == 0)
					return 0;
				alen = 1 + (__u32)b4;
			} else if (!addr_len(b3, &alen)) {
				return 0;
			}
			need = 4 + alen + 2;
		}
		from = 0x16;
		to = 0x05;
	}

	/*
	 * Trailing bytes are allowed (a client may pipeline application data
	 * right behind CONNECT), but the control message itself must be whole.
	 */
	if (avail < need)
		return 0;

	/* bpf_l4_csum_replace() wants the word as the CPU reads it. */
	old = bpf_ntohs((__u16)((__u16)(from << 8) | b1));
	new = bpf_ntohs((__u16)((__u16)(to << 8) | b1));

	if (bpf_skb_store_bytes(skb, base, &to, 1, 0) < 0)
		return 0;
	bpf_l4_csum_replace(skb, l4off + __builtin_offsetof(struct tcphdr, check),
			    old, new, 2);

	return need;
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
