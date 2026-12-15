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
 *
 * WHAT A SOCKET SAYS OF ITSELF. getsockname is an IPv4 address with no address and no port (0.0.0.0:0: no bind is kept, so
 * a program that binds a port and asks which one is told 0), getsockopt is the int 0 for every option (SO_ERROR 0 is "the
 * connect went through", the question a non-blocking connect asks; SO_TYPE would be 0, not SOCK_STREAM). Both cut the answer
 * to the caller's length and set the length, as Linux does. sendmsg is taken whole, as a send: its answer is the sum of the
 * lengths of its pieces (msg_iov, msg_iovlen; more than UIO_MAXIOV 1024 pieces is -EMSGSIZE, as on Linux). The address a
 * datagram's msghdr names is not read into the record yet (the observer reads an address that is an argument: net_*).
 *
 * EVENT DESCRIPTORS share the table (owner, 2026-12-16: epoll_create, epoll_create1 and eventfd2 unmodelled in 5 and 4 of 255
 * runs): epoll_create1, eventfd and eventfd2 hand out the next descriptor, epoll_create too unless its size is 0 or less
 * (-EINVAL, as Linux); epoll_ctl succeeds on a descriptor of the table (-EBADF on another) and epoll_wait and epoll_pwait
 * answer 0, nothing ready, as poll does (emu_sys.c). A read of an eventfd is the end of the stream as a socket's is (Linux
 * would block until the counter moves, which nothing here does), and the table does not tell an event descriptor from a
 * socket: a connect on one succeeds.
 */
#include "emu_sys_net_private.h"

#define NET_I386   (1ull << 32)         /* an i386 number with no amd64 row, as kgenome_emu_sys_i386_nr passes it */
#define NET_EBADF  ((uint64_t)-9)
#define NET_EFAULT ((uint64_t)-14)
#define NET_EINVAL ((uint64_t)-22)
#define NET_EMFILE ((uint64_t)-24)
#define NET_ENOTSOCK ((uint64_t)-88)
#define NET_EMSGSIZE ((uint64_t)-90)
#define NET_IOV_MAX 1024u               /* UIO_MAXIOV: the kernel's own bound on a message's pieces */

/* amd64 numbers of the operations, the vocabulary every route below is translated into */
enum { NET_READ = 0, NET_WRITE = 1, NET_SOCKET = 41, NET_CONNECT = 42, NET_ACCEPT = 43, NET_SENDTO = 44, NET_RECVFROM = 45, NET_SENDMSG = 46,
       NET_SHUTDOWN = 48, NET_BIND = 49, NET_LISTEN = 50, NET_GETSOCKNAME = 51, NET_SETSOCKOPT = 54, NET_GETSOCKOPT = 55,
       NET_ACCEPT4 = 288, NET_EPOLL_CREATE = 213, NET_EPOLL_WAIT = 232, NET_EPOLL_CTL = 233, NET_EPOLL_PWAIT = 281, NET_EVENTFD = 284,
       NET_EVENTFD2 = 290, NET_EPOLL_CREATE1 = 291 };

static int net_is_fd(const struct kgenome_emu *e, uint64_t fd)
{
	return fd >= KGENOME_EMU_NET_FD0 && fd - KGENOME_EMU_NET_FD0 < e->lin_sock_n;
}

/* KNOWN DEFECT EMU-NET-FDMAX (2026-12-16, M) [sev L]: descriptors start at KGENOME_EMU_NET_FD0 (16) and KGENOME_EMU_NET_FDS (1024) are made, so the
 * last is 1039, where Linux's RLIMIT_NOFILE 1024 answers EMFILE at 1024. Trigger: a program that opens sockets until it fails. Effect: it is handed
 * fds 1024-1039 a real one never gets (bc5c2358...: 15 extra connects, then FD_SET(1024) aborts in __fdelt_chk). Reproducer: that sample with
 * tools/emu_unsupported.py. Fix: answer EMFILE when KGENOME_EMU_NET_FD0 + lin_sock_n reaches KGENOME_EMU_NET_FDS. */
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
	case 365: return NET_GETSOCKOPT;
	case 366: return NET_SETSOCKOPT;
	case 367: return NET_GETSOCKNAME;
	case 369: return NET_SENDTO;
	case 370: return NET_SENDMSG;
	case 371: return NET_RECVFROM;
	case 373: return NET_SHUTDOWN;
	case 254: return NET_EPOLL_CREATE;
	case 255: return NET_EPOLL_CTL;
	case 256: return NET_EPOLL_WAIT;
	case 319: return NET_EPOLL_PWAIT;
	case 323: return NET_EVENTFD;
	case 328: return NET_EVENTFD2;
	case 329: return NET_EPOLL_CREATE1;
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
	case 6:  return NET_GETSOCKNAME;
	case 9:  return NET_SENDTO;
	case 10: return NET_RECVFROM;
	case 11: return NET_SENDTO;
	case 12: return NET_RECVFROM;
	case 13: return NET_SHUTDOWN;
	case 14: return NET_SETSOCKOPT;
	case 15: return NET_GETSOCKOPT;
	case 16: return NET_SENDMSG;
	case 18: return NET_ACCEPT4;
	default: return 0;
	}
}

/* `n` bytes of `val` into the buffer at `va`, cut to the u32 length at `lenp`, which is then set to `n` */
static uint64_t net_answer(struct kgenome_emu *e, uint64_t va, uint64_t lenp, const void *val, uint32_t n)
{
	uint32_t len;

	if (!kgenome_emu_mem_rd(e, lenp, &len, sizeof len))
		return NET_EFAULT;
	if (len > n)
		len = n;
	if ((len && !kgenome_emu_mem_wr(e, va, val, len)) || !kgenome_emu_mem_wr(e, lenp, &n, sizeof n))
		return NET_EFAULT;
	return 0;
}

/* sendmsg(fd, msg): the bytes of every piece, read off msghdr (msg_iov at two words, msg_iovlen at three, both widths). */
static uint64_t net_sendmsg(struct kgenome_emu *e, uint64_t msg)
{
	const unsigned ws = e->bits == 64 ? 8u : 4u;
	uint64_t iov = 0, n = 0, len, sum = 0, k;

	if (!kgenome_emu_mem_rd(e, msg + 2u * ws, &iov, ws) || !kgenome_emu_mem_rd(e, msg + 3u * ws, &n, ws))
		return NET_EFAULT;
	if (n > NET_IOV_MAX)
		return NET_EMSGSIZE;
	for (k = 0; k < n; k++) {
		len = 0;
		if (!kgenome_emu_mem_rd(e, iov + (2u * k + 1u) * ws, &len, ws))
			return NET_EFAULT;
		sum += len;
	}
	return ws == 4u ? (uint32_t)sum : sum;
}

static uint64_t net_op(struct kgenome_emu *e, unsigned op, const uint64_t *a)
{
	switch (op) {
	case NET_SOCKET:
	case NET_EPOLL_CREATE1:
	case NET_EVENTFD:
	case NET_EVENTFD2:
		return net_new(e);
	case NET_EPOLL_CREATE:
		return (int32_t)a[0] <= 0 ? NET_EINVAL : net_new(e);
	case NET_EPOLL_CTL:
		return net_is_fd(e, a[0]) ? 0u : NET_EBADF;
	case NET_EPOLL_WAIT:
	case NET_EPOLL_PWAIT:
		return 0;                       /* nothing is ready */
	case NET_ACCEPT:
	case NET_ACCEPT4:
		return net_is_fd(e, a[0]) ? net_new(e) : NET_ENOTSOCK;
	case NET_SENDTO:
		return net_is_fd(e, a[0]) ? (uint64_t)(e->bits == 32 ? (uint32_t)a[2] : a[2]) : NET_ENOTSOCK;
	case NET_RECVFROM:
		return net_is_fd(e, a[0]) ? 0u : NET_ENOTSOCK;
	case NET_SENDMSG:
		return net_is_fd(e, a[0]) ? net_sendmsg(e, a[1]) : NET_ENOTSOCK;
	case NET_GETSOCKNAME: {
		static const uint8_t any4[16] = { 2, 0 };          /* AF_INET, port 0, 0.0.0.0 */

		return net_is_fd(e, a[0]) ? net_answer(e, a[1], a[2], any4, sizeof any4) : NET_ENOTSOCK;
	}
	case NET_GETSOCKOPT: {
		static const uint32_t zero;

		return net_is_fd(e, a[0]) ? net_answer(e, a[3], a[4], &zero, sizeof zero) : NET_ENOTSOCK;
	}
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
		a[k] = kgenome_emu_sys_reg(e, k);   /* all six for the dispatch below: not a claim that the call takes them */
	if (nr == NET_READ && net_is_fd(e, a[0]))
		return 0;                       /* the end of the stream */
	if (nr == NET_WRITE && net_is_fd(e, a[0]))
		return e->bits == 32 ? (uint32_t)a[2] : a[2];
	if (nr == (102u | NET_I386)) {          /* socketcall(op, args): the arguments are words of an array */
		uint32_t w[5] = { 0, 0, 0, 0, 0 };

		op = net_sockcall(a[0]);
		if (!op) {
			*mine = 0;
			return 0;
		}
		if (op != NET_SOCKET && !kgenome_emu_mem_rd(e, a[1], w, op == NET_GETSOCKOPT ? 20u : 12u))
			return NET_EFAULT;         /* getsockopt's array has five words, the others' first three are read */
		for (k = 0; k < 5u; k++)
			a[k] = w[k];
		return net_op(e, op, a);
	}
	if (nr & NET_I386)
		op = net_i386(nr & ~NET_I386);
	else if (nr == NET_SOCKET || nr == NET_CONNECT || nr == NET_ACCEPT || nr == NET_SENDTO || nr == NET_RECVFROM ||
		 nr == NET_SHUTDOWN || nr == NET_BIND || nr == NET_LISTEN || nr == NET_SETSOCKOPT || nr == NET_ACCEPT4 ||
		 nr == NET_GETSOCKNAME || nr == NET_GETSOCKOPT || nr == NET_SENDMSG || nr == NET_EPOLL_CREATE || nr == NET_EPOLL_CTL ||
		 nr == NET_EPOLL_WAIT || nr == NET_EPOLL_PWAIT || nr == NET_EVENTFD || nr == NET_EVENTFD2 || nr == NET_EPOLL_CREATE1)
		op = (unsigned)nr;
	if (!op) {
		*mine = 0;
		return 0;
	}
	return net_op(e, op, a);
}
