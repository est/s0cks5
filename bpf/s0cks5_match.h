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
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
 */
#ifndef S0CKS5_MATCH_H
#define S0CKS5_MATCH_H

/* Payload prefix needed to classify any control message (b[0] .. b[4]). */
#define S0_HDR_LEN 8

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

/* Address field length for a fixed-size ATYP; 0 for the domain form. */
S0_INLINE int s0_addr_len(unsigned char atyp, unsigned int *alen)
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

S0_INLINE struct s0_match s0_none(void)
{
	struct s0_match m = { S0_KIND_NONE, 0 };

	return m;
}

/* Length of "ATYP addr port" starting at b[3]; 0 when it cannot be parsed. */
S0_INLINE unsigned int s0_tail_len(const unsigned char *b, unsigned int avail)
{
	unsigned int alen;

	switch (b[3]) {
	case 0x01:
	case 0x04:
		if (!s0_addr_len(b[3], &alen))
			return 0;
		break;
	case 0x03:
		if (avail < 5 || b[4] == 0)
			return 0;
		alen = 1 + (unsigned int)b[4];
		break;
	default:
		return 0;
	}
	return alen + 2;
}

/* client -> server: greeting then request. */
S0_INLINE struct s0_match s0_match_c2s(const unsigned char *b,
				       unsigned int avail, int second)
{
	struct s0_match m = s0_none();
	unsigned int need;

	if (avail < 2 || b[0] != 0x05)
		return m;

	if (!second) {
		if (b[1] == 0 || b[1] > S0_MAX_METHODS)
			return m;
		need = 2 + (unsigned int)b[1];
	} else {
		unsigned int tail;

		if (avail < 4 || b[1] != 0x01 || b[2] != 0x00)
			return m;
		tail = s0_tail_len(b, avail);
		if (!tail)
			return m;
		need = 4 + tail;
	}

	if (avail < need)
		return m;
	m.kind = second ? S0_KIND_REQUEST : S0_KIND_GREETING;
	m.len = need;
	return m;
}

/* server -> client: method selection then reply. */
S0_INLINE struct s0_match s0_match_s2c(const unsigned char *b,
				       unsigned int avail, int second)
{
	struct s0_match m = s0_none();
	unsigned int need;

	if (avail < 2 || b[0] != 0x16)
		return m;

	if (!second) {
		if (b[1] != 0x00)
			return m;
		need = 2;
	} else {
		unsigned int tail;

		/* REP 0x00..0x08 and RSV 0x00; a TLS record has 03 03 here. */
		if (avail < 4 || b[1] > 0x08 || b[2] != 0x00)
			return m;
		tail = s0_tail_len(b, avail);
		if (!tail)
			return m;
		need = 4 + tail;
	}

	if (avail < need)
		return m;
	m.kind = second ? S0_KIND_REPLY : S0_KIND_METHOD;
	m.len = need;
	return m;
}

#endif /* S0CKS5_MATCH_H */
