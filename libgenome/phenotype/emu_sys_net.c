/*
 * emu_sys_net.c - the sockets of the Linux guest.
 *
 * WHY THERE ARE ANY. Every socket call was -ENOSYS, and a program told that socket() does not exist stops there: measured on
 * the msfvenom x64 reverse shell (shikata_ga_nai), socket -ENOSYS and exit after 1570 instructions, so the connect that names
 * the peer was never made and the run could not say where the program wanted to go. The i386 stagers did reach connect
 * (socketcall -ENOSYS, retried in a loop). The peer is read off the call by the observer (emu_obs.c, net_*); this file only
 * lets the program get that far.
 *
 * WHAT THE PEER IS: nobody. socket() hands out a descriptor, connect, bind, listen, shutdown and setsockopt succeed, a send
 * is taken whole, and a receive is the end of the stream (0): the peer accepted the connection and closed it, an ordinary
 * thing a program is written to handle, and the same answer the terminal gets (emu_sys.c, read). The Windows environment's
 * scripted peer answers a stager's length word (emu_winapi.c, win_net); this one does not invent bytes. A call on a
 * descriptor that is not one of these sockets is -ENOTSOCK, as on Linux.
 */
#include "emu_sys_net_private.h"

#define NET_I386   (1ull << 32)         /* an i386 number with no amd64 row, as kgenome_emu_sys_i386_nr passes it */
#define NET_EFAULT ((uint64_t)-14)
#define NET_EMFILE ((uint64_t)-24)
#define NET_ENOTSOCK ((uint64_t)-88)

/* amd64 numbers of the operations, the vocabulary every route below is translated into */
enum { NET_READ = 0, NET_WRITE = 1, NET_SOCKET = 41, NET_CONNECT = 42, NET_ACCEPT = 43, NET_SENDTO = 44, NET_RECVFROM = 45,
       NET_SHUTDOWN = 48, NET_BIND = 49, NET_LISTEN = 50, NET_SETSOCKOPT = 54, NET_ACCEPT4 = 288 };

static int net_is_fd(const struct kgenome_emu *e, uint64_t fd)
{
	return fd >= KGENOME_EMU_NET_FD0 && fd - KGENOME_EMU_NET_FD0 < e->lin_sock_n;
}

static uint64_t net_new(struct kgenome_emu *e)
{
	if (e->lin_sock_n >= KGENOME_EMU_NET_FDS)
		return NET_EMFILE;
	return KGENOME_EMU_NET_FD0 + e->lin_sock_n++;
}

/* i386's own numbers for the socket calls (asm/unistd_32.h, 359-373), as amd64's; 0 when not one. */
static unsigned net_i386(uint64_t nr)
{
	switch (nr) {
	case 359: return NET_SOCKET;
	case 361: return NET_BIND;
	case 362: return NET_CONNECT;
	case 363: return NET_LISTEN;
	case 364: return NET_ACCEPT4;
	case 366: return NET_SETSOCKOPT;
	case 369: return NET_SENDTO;
	case 371: return NET_RECVFROM;
	case 373: return NET_SHUTDOWN;
	default:  return 0;
	}
}

/* socketcall's operation (linux/net.h SYS_*), as amd64's; 0 when not one. send and recv are sendto and recvfrom with the
 * same first three arguments. */
static unsigned net_sockcall(uint64_t sub)
{
	switch (sub) {
	case 1:  return NET_SOCKET;
	case 2:  return NET_BIND;
	case 3:  return NET_CONNECT;
	case 4:  return NET_LISTEN;
	case 5:  return NET_ACCEPT;
	case 9:  return NET_SENDTO;
	case 10: return NET_RECVFROM;
	case 11: return NET_SENDTO;
	case 12: return NET_RECVFROM;
	case 13: return NET_SHUTDOWN;
	case 14: return NET_SETSOCKOPT;
	case 18: return NET_ACCEPT4;
	default: return 0;
	}
}

static uint64_t net_op(struct kgenome_emu *e, unsigned op, const uint64_t *a)
{
	switch (op) {
	case NET_SOCKET:
		return net_new(e);
	case NET_ACCEPT:
	case NET_ACCEPT4:
		return net_is_fd(e, a[0]) ? net_new(e) : NET_ENOTSOCK;
	case NET_SENDTO:
		return net_is_fd(e, a[0]) ? (uint64_t)(e->bits == 32 ? (uint32_t)a[2] : a[2]) : NET_ENOTSOCK;
	case NET_RECVFROM:
		return net_is_fd(e, a[0]) ? 0u : NET_ENOTSOCK;
	default:                                /* connect, bind, listen, shutdown, setsockopt */
		return net_is_fd(e, a[0]) ? 0u : NET_ENOTSOCK;
	}
}

uint64_t kgenome_emu_sys_net(struct kgenome_emu *e, uint64_t nr, int *mine)
{
	uint64_t a[6];
	unsigned op = 0, k;

	*mine = 1;
	for (k = 0; k < 6u; k++)
		a[k] = kgenome_emu_sys_arg(e, k);
	if (nr == NET_READ && net_is_fd(e, a[0]))
		return 0;                       /* the end of the stream */
	if (nr == NET_WRITE && net_is_fd(e, a[0]))
		return e->bits == 32 ? (uint32_t)a[2] : a[2];
	if (nr == (102u | NET_I386)) {          /* socketcall(op, args): the arguments are words of an array */
		uint32_t w[3] = { 0, 0, 0 };

		op = net_sockcall(a[0]);
		if (!op) {
			*mine = 0;
			return 0;
		}
		if (op != NET_SOCKET && !kgenome_emu_mem_rd(e, a[1], w, sizeof w))
			return NET_EFAULT;
		a[0] = w[0];
		a[1] = w[1];
		a[2] = w[2];
		return net_op(e, op, a);
	}
	if (nr & NET_I386)
		op = net_i386(nr & ~NET_I386);
	else if (nr == NET_SOCKET || nr == NET_CONNECT || nr == NET_ACCEPT || nr == NET_SENDTO || nr == NET_RECVFROM ||
		 nr == NET_SHUTDOWN || nr == NET_BIND || nr == NET_LISTEN || nr == NET_SETSOCKOPT || nr == NET_ACCEPT4)
		op = (unsigned)nr;
	if (!op) {
		*mine = 0;
		return 0;
	}
	return net_op(e, op, a);
}
