/*
 * SOCKS5 control-message matcher, shared by the tc/eBPF program and the
 * host-side unit tests.
 *
 * Plain C with no includes so it compiles both with `clang -target bpf` and
 * with a host compiler.  The caller supplies a buffer holding at least
 * S0_HDR_LEN payload bytes, zero-padded past `avail`, and the number of bytes
 * actually present.
 *
 * A message is only recognised when its whole layout fits in `avail`: RSV
 * byte zero, a known ATYP, and a length that matches the declared field
 * sizes.  Checking the leading byte alone is not enough, because TLS
 * handshake records also start with 0x16.
 *
 * Note on roles: all four messages rewrite the same byte (b[0]) and differ
 * only in how long they are, so telling a greeting from a request (or a
 * method selection from a reply) only matters for measuring the message and
 * for counting how many control messages a direction has sent.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
 */
#ifndef S0CKS5_MATCH_H
#define S0CKS5_MATCH_H

/* Payload prefix needed to classify any control message (b[0] .. b[4]). */
#define S0_HDR_LEN 5

#define S0_MAX_METHODS 8

#define S0_KIND_NONE 0
#define S0_KIND_GREETING 1 /* 05 NMETHODS methods[]        */
#define S0_KIND_REQUEST 2  /* 05 CMD RSV ATYP addr port    */
#define S0_KIND_METHOD 3   /* 16 00                        */
#define S0_KIND_REPLY 4    /* 16 REP RSV ATYP addr port    */

#ifndef S0_INLINE
#define S0_INLINE static inline
#endif

struct s0_match {
	unsigned int kind;
	unsigned int len; /* full message length, 0 when kind is NONE */
};

/* Length of "ATYP addr port" starting at b[3]; 0 when it cannot be parsed. */
S0_INLINE unsigned int s0_tail_len(const unsigned char *b, unsigned int avail)
{
	switch (b[3]) {
	case 0x01: /* IPv4 */
		return 4 + 2;
	case 0x04: /* IPv6 */
		return 16 + 2;
	case 0x03: /* domain: length byte then the name */
		if (avail < 5 || b[4] == 0)
			return 0;
		return 1 + (unsigned int)b[4] + 2;
	}
	return 0;
}

/* client -> server: greeting then request. */
S0_INLINE struct s0_match s0_match_c2s(const unsigned char *b,
				       unsigned int avail, int second)
{
	struct s0_match m = { S0_KIND_NONE, 0 };
	unsigned int need, tail;

	if (avail < 2 || b[0] != 0x05)
		return m;

	if (!second) {
		/* greeting: 05 NMETHODS methods[] */
		if (b[1] == 0 || b[1] > S0_MAX_METHODS)
			return m;
		need = 2 + (unsigned int)b[1];
		if (avail < need)
			return m;
		m.kind = S0_KIND_GREETING;
	} else {
		/* request: 05 CMD RSV ATYP addr port */
		if (avail < 4 || b[1] != 0x01 || b[2] != 0x00)
			return m;
		tail = s0_tail_len(b, avail);
		if (!tail)
			return m;
		need = 4 + tail;
		if (avail < need)
			return m;
		m.kind = S0_KIND_REQUEST;
	}

	m.len = need;
	return m;
}

/* server -> client: method selection then reply. */
S0_INLINE struct s0_match s0_match_s2c(const unsigned char *b,
				       unsigned int avail, int second)
{
	struct s0_match m = { S0_KIND_NONE, 0 };
	unsigned int need, tail;

	if (avail < 2 || b[0] != 0x16)
		return m;

	if (!second) {
		/* 16 00 accepted, 16 FF no acceptable methods.  A TLS record
		 * has 03 here, so the two stay apart. */
		if (b[1] != 0x00 && b[1] != 0xff)
			return m;
		m.kind = S0_KIND_METHOD;
		m.len = 2;
		return m;
	}

	/* reply: 16 REP RSV ATYP addr port */
	if (avail < 4 || b[1] > 0x08 || b[2] != 0x00)
		return m;
	tail = s0_tail_len(b, avail);
	if (!tail)
		return m;
	need = 4 + tail;
	if (avail < need)
		return m;
	m.kind = S0_KIND_REPLY;
	m.len = need;
	return m;
}

#endif /* S0CKS5_MATCH_H */
