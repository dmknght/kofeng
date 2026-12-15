/*
 * emu_win_net.c - the name resolver and the byte-order helpers of ws2_32: gethostbyname, getaddrinfo, GetAddrInfoW,
 * freeaddrinfo, inet_addr, htons, ntohs, htonl, ntohl.
 *
 * WHY. A program that connects to a NAME asks the resolver first, and with no resolver it stops there: the name it
 * wanted was never said with the address it would have used. These names were not exported by the emulator's ws2_32 at
 * all, so a GetProcAddress of one answered 0.
 *
 * WHAT A NAME RESOLVES TO. There is no network, so a name is answered with an address of 198.18.0.0/15 (RFC 2544, set
 * aside for benchmarking, never routed): the first name 198.18.0.1, the next 198.18.0.2, the same name the same
 * address. The table of those answers is the environment's (kgenome_emu_win_dns_name), and a connect to one of them is
 * said with the name it came from (emu_obs.c, KGENOME_EMU_OBS_C_RESOLVED): the address is ours and means nothing, the
 * name is the program's. A dotted address given as the name is its own answer, as the real resolver does.
 *
 * LIMIT. KGENOME_EMU_WIN_DNS_MAX names a run: a name past them is answered "host not found" (WSAHOST_NOT_FOUND) and
 * is still said, as the string argument of the call that asked (the call row); only the connect that would have used it
 * is not reached. A name is read up to 255 bytes (a DNS name is at most 253). IPv6 is not answered (AF_INET only).
 *
 * LINUX TOO (owner, 2026-12-16: a dynamic ELF's gethostbyname, inet_addr, htons, emu_lin_libc_model.c): the same answers
 * and the same table, through kgenome_emu_net_do with the arguments read by the caller's convention. What differs is glibc's
 * layout - struct hostent has int h_addrtype and h_length where HOSTENT has shorts, struct addrinfo has ai_addr before
 * ai_canonname - and the error, which glibc keeps in h_errno and getaddrinfo's answer (EAI_NONAME -2), not in a last error.
 */
#include "emu_win_private.h"
#include <stdlib.h>
#include <string.h>

#define NET_WSAHOST_NOT_FOUND 11001u
#define NET_EAI_NONAME        11001u    /* getaddrinfo's EAI_NONAME is WSAHOST_NOT_FOUND on Windows */

struct kgenome_emu_win_dns {
	uint32_t n;
	char name[KGENOME_EMU_WIN_DNS_MAX][KGENOME_EMU_WIN_DNS_NAME];
};

static uint32_t bswap16(uint32_t v) { return (v >> 8 & 0xffu) | (v & 0xffu) << 8; }
static uint32_t bswap32(uint32_t v) { return v >> 24 | (v >> 8 & 0xff00u) | (v << 8 & 0xff0000u) | v << 24; }

/* The name at `p` (`wide`: UTF-16LE, its low bytes), at most KGENOME_EMU_WIN_DNS_NAME - 1 bytes; 0 when unreadable,
 * empty or longer, or a character above U+00FF. */
static unsigned net_name(struct kgenome_emu *e, uint64_t p, int wide, char out[KGENOME_EMU_WIN_DNS_NAME])
{
	unsigned i;

	for (i = 0; i < KGENOME_EMU_WIN_DNS_NAME; i++) {
		uint16_t c = 0;

		if (!p || !kgenome_emu_mem_rd(e, p + (uint64_t)i * (wide ? 2u : 1u), &c, wide ? 2u : 1u) || c > 0xffu)
			return 0;
		out[i] = (char)c;
		if (!c)
			return i;
	}
	return 0;
}

/* A dotted IPv4 address, four decimal parts of 0-255: 1 and its bytes in network order. */
static int net_dotted(const char *s, uint8_t a[4])
{
	unsigned k, v;

	for (k = 0; k < 4u; k++) {
		const char *st = s;

		for (v = 0; *s >= '0' && *s <= '9' && v <= 255u; s++)
			v = v * 10u + (unsigned)(*s - '0');
		if (s == st || v > 255u || *s != (k < 3u ? '.' : '\0'))
			return 0;
		a[k] = (uint8_t)v;
		s++;
	}
	return 1;
}

/* The address `name` resolves to (network order): its own if it is dotted, else the table's, a new row when it is not
 * there yet. 0 when the table is full or cannot be made. */
static int net_resolve(struct kgenome_emu *e, const char *name, uint8_t a[4])
{
	uint32_t i;

	if (net_dotted(name, a))
		return 1;
	if (!e->dns && !(e->dns = calloc(1, sizeof *e->dns)))
		return 0;
	for (i = 0; i < e->dns->n && strcmp(e->dns->name[i], name); i++)
		;
	if (i == e->dns->n) {
		if (i >= KGENOME_EMU_WIN_DNS_MAX)
			return 0;
		memcpy(e->dns->name[i], name, strlen(name) + 1u);
		e->dns->n++;
	}
	a[0] = 198;
	a[1] = (uint8_t)(18u + ((i + 1u) >> 16));
	a[2] = (uint8_t)((i + 1u) >> 8);
	a[3] = (uint8_t)(i + 1u);
	return 1;
}

const char *kgenome_emu_win_dns_name(const struct kgenome_emu *e, const uint8_t a[4])
{
	const uint32_t i = ((uint32_t)(a[1] - 18u) << 16 | (uint32_t)a[2] << 8 | a[3]) - 1u;

	if (!e->dns || a[0] != 198u || (a[1] != 18u && a[1] != 19u) || i >= e->dns->n)
		return NULL;
	return e->dns->name[i];
}

/* gethostbyname(name): a HOSTENT with one address, in the process heap: { h_name, h_aliases, h_addrtype 2, h_length 4,
 * h_addr_list } (16 bytes on i386, 32 on amd64), then the alias list { NULL }, the address list { &addr, NULL }, the
 * address and the name. */
static uint64_t net_gethostbyname(struct kgenome_emu *e, const struct kgenome_emu_net_req *q)
{
	/* glibc i386: h_addrtype and h_length are ints, so h_addr_list is at 16 and the struct 20 bytes; amd64 pads both to 32 */
	const unsigned w = e->bits == 32 ? 4u : 8u, hs = e->bits == 32 ? (q->lin ? 20u : 16u) : 32u;
	char nm[KGENOME_EMU_WIN_DNS_NAME];
	uint8_t a[4], blk[32 + 3 * 8 + 4 + KGENOME_EMU_WIN_DNS_NAME];
	const unsigned len = net_name(e, q->a[0], 0, nm);
	uint64_t h, p[5];
	unsigned k, o;

	if (!len || !net_resolve(e, nm, a) || !(h = kgenome_emu_win_heap_alloc(e, sizeof blk))) {
		if (!q->lin)
			e->win_last_error = NET_WSAHOST_NOT_FOUND;
		return 0;
	}
	memset(blk, 0, sizeof blk);
	/* h_name, h_aliases, h_addr_list, then the lists: the alias list is one NULL, the address list &addr and a NULL */
	p[0] = h + hs + 3u * w + 4u;            /* the name, after the address */
	p[1] = h + hs;                          /* the alias list */
	p[2] = h + hs + w;                      /* the address list */
	p[3] = h + hs + 3u * w;                 /* the address */
	for (k = 0; k < w; k++) {
		blk[k] = (uint8_t)(p[0] >> (8u * k));
		blk[w + k] = (uint8_t)(p[1] >> (8u * k));
		blk[hs - w + k] = (uint8_t)(p[2] >> (8u * k));
		blk[hs + w + k] = (uint8_t)(p[3] >> (8u * k));
	}
	blk[2u * w] = 2;                        /* h_addrtype AF_INET */
	blk[2u * w + (q->lin ? 4u : 2u)] = 4;   /* h_length */
	o = hs + 3u * w;
	memcpy(blk + o, a, 4);
	memcpy(blk + o + 4u, nm, len + 1u);
	if (!kgenome_emu_mem_wr(e, h, blk, o + 4u + len + 1u))
		return 0;
	return h;
}

/* getaddrinfo(node, service, hints, res) and GetAddrInfoW: one ADDRINFO { ai_flags, ai_family 2, ai_socktype,
 * ai_protocol, ai_addrlen 16, ai_canonname NULL, ai_addr, ai_next NULL } (32 bytes on i386, 48 on amd64), the socket
 * type and protocol the hints asked for, then the sockaddr_in with the service's port when it is a number. */
static uint64_t net_getaddrinfo(struct kgenome_emu *e, const struct kgenome_emu_net_req *q, int wide)
{
	const unsigned w = e->bits == 32 ? 4u : 8u, as = e->bits == 32 ? 32u : 48u;
	const uint64_t noname = q->lin ? (e->bits == 32 ? 0xfffffffeu : (uint64_t)-2) : NET_EAI_NONAME;   /* glibc EAI_NONAME -2 */
	char nm[KGENOME_EMU_WIN_DNS_NAME], sv[KGENOME_EMU_WIN_DNS_NAME];
	const uint64_t hints = q->a[2], res = q->a[3];
	uint8_t a[4], blk[48 + 16];
	uint32_t hv[4] = { 0, 0, 0, 0 };
	unsigned port = 0, k;
	uint64_t r, sa;

	if (!res || !net_name(e, q->a[0], wide, nm) || !net_resolve(e, nm, a))
		return noname;
	if (net_name(e, q->a[1], wide, sv))
		for (k = 0; sv[k] >= '0' && sv[k] <= '9' && port < 65536u; k++)
			port = port * 10u + (unsigned)(sv[k] - '0');
	if (port > 65535u)
		port = 0;
	if (hints)
		(void)kgenome_emu_mem_rd(e, hints, hv, sizeof hv);
	if (!(r = kgenome_emu_win_heap_alloc(e, as + 16u)))
		return noname;
	sa = r + as;
	memset(blk, 0, sizeof blk);
	blk[4] = 2;                                             /* ai_family AF_INET */
	memcpy(blk + 8, &hv[2], 4);                             /* ai_socktype */
	memcpy(blk + 12, &hv[3], 4);                            /* ai_protocol */
	blk[16] = 16;                                           /* ai_addrlen */
	for (k = 0; k < w; k++)
		blk[16u + (q->lin ? 1u : 2u) * w + k] = (uint8_t)(sa >> (8u * k));  /* ai_addr: glibc's after ai_addrlen,
								     * Windows' after ai_canonname too */
	blk[as] = 2;                                            /* sin_family */
	blk[as + 2u] = (uint8_t)(port >> 8);
	blk[as + 3u] = (uint8_t)port;
	memcpy(blk + as + 4u, a, 4);
	if (!kgenome_emu_mem_wr(e, r, blk, as + 16u) || !kgenome_emu_mem_wr(e, res, &r, w))
		return noname;
	return 0;
}

uint64_t kgenome_emu_net_do(struct kgenome_emu *e, const struct kgenome_emu_net_req *q, int *mine)
{
	const char *name = q->name;
	const uint32_t a0 = (uint32_t)q->a[0];

	*mine = 1;
	if (!strcmp(name, "htons") || !strcmp(name, "ntohs"))
		return bswap16(a0 & 0xffffu);
	if (!strcmp(name, "htonl") || !strcmp(name, "ntohl"))
		return bswap32(a0);
	if (!strcmp(name, "inet_addr")) {
		char nm[KGENOME_EMU_WIN_DNS_NAME];
		uint8_t a[4];

		if (!net_name(e, q->a[0], 0, nm) || !net_dotted(nm, a))
			return 0xffffffffu;                     /* INADDR_NONE */
		return (uint32_t)a[0] | (uint32_t)a[1] << 8 | (uint32_t)a[2] << 16 | (uint32_t)a[3] << 24;
	}
	if (!strcmp(name, "gethostbyname"))
		return net_gethostbyname(e, q);
	if (!strcmp(name, "getaddrinfo") || (!q->lin && !strcmp(name, "GetAddrInfoW")))
		return net_getaddrinfo(e, q, name[0] == 'G');
	if (!strcmp(name, "freeaddrinfo") || (!q->lin && !strcmp(name, "FreeAddrInfoW")))
		return 0;
	*mine = 0;
	return 0;
}

/* ws2_32's: the arguments by the Windows convention in force */
uint64_t kgenome_emu_win_net_do(struct kgenome_emu *e, const char *name, int *mine)
{
	struct kgenome_emu_net_req q = { name, { 0, 0, 0, 0 }, 0 };
	unsigned k;

	for (k = 0; k < 4u; k++)
		q.a[k] = kgenome_emu_win_arg(e, k);
	return kgenome_emu_net_do(e, &q, mine);
}
