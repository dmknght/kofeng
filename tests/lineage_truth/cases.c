/*
 * cases.c - lineage ground truth (lgcause, 2026-11-26). Each function is ONE case; the links it MUST have are written above it as
 *   EXPECT <consumer call>#<k> <role> <- <producer call>#<k>     (#k: the k-th call of that name in the function, in source order)
 * and the links it must NOT have as NOT. Built by build.sh with gcc and clang, -O0 and -O2, as a PIE (ET_DYN) and as an object (ET_REL),
 * and once statically (the libc wrapper case). check.py compares the engine's links (tools/lgprobe) with these lines.
 */
#define _GNU_SOURCE
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>

struct cred { int usage; long uid, gid, suid, sgid; };
extern struct cred *prepare_creds(void);
extern int commit_creds(struct cred *c);

#define NI __attribute__((noinline))
static struct sockaddr_in sa;
volatile int g_cond;

/* C1 give_root.
 * EXPECT store#1 buffer <- prepare_creds#1 ; store#2..4 buffer <- prepare_creds#1 (chained store#k-1 -> store#k SHARED)
 * EXPECT commit_creds#1 buffer <- prepare_creds#1 (drawn from store#4, which dominates it) */
NI int c1_giveroot(void)
{
	struct cred *c = prepare_creds();

	if (!c)
		return -1;
	c->uid = 0;
	c->gid = 0;
	c->suid = 0;
	c->sgid = 0;
	return commit_creds(c);
}

/* C2 two descriptors, two connects.
 * EXPECT connect#1 fd <- socket#1 ; connect#2 fd <- socket#2 ; NOT connect#2 fd <- socket#1 ; NOT connect#1 fd <- socket#2
 * NOT connect#2 <- connect#1 (SHARED: they are two descriptors) */
NI int c2_twofd(void)
{
	int a = socket(AF_INET, SOCK_STREAM, 0);
	int b = socket(AF_INET, SOCK_DGRAM, 0);

	connect(a, (struct sockaddr *)&sa, sizeof sa);
	return connect(b, (struct sockaddr *)&sa, sizeof sa);
}

/* C3 two buffers from two mallocs.
 * EXPECT read#1 buffer <- malloc#1 ; read#2 buffer <- malloc#2 ; NOT read#2 buffer <- malloc#1 ; NOT read#2 <- read#1 */
NI long c3_twobuf(void)
{
	char *p = malloc(16);
	char *q = malloc(32);

	read(0, p, 16);
	return read(0, q, 32);
}

/* C4 one function called twice: each call makes its own descriptor.
 * EXPECT connect#1 fd <- socket#1 (in mk) ; write#1 fd <- socket#1 (in mk)
 * NOT write#1 fd <- connect#1 (SHARED: the use chain would say they share one value; they are two sockets) */
NI int c4_mk(void)
{
	return socket(AF_INET, SOCK_STREAM, 0);
}
NI long c4_twice(void)
{
	int a = c4_mk();
	int b = c4_mk();

	connect(a, (struct sockaddr *)&sa, sizeof sa);
	return write(b, "x", 1);
}

/* C5 a value copied to another register.
 * EXPECT connect#1 fd <- socket#1 */
NI int c5_copy(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0), g;

	__asm__ volatile("mov %1, %0" : "=r"(g) : "r"(fd));
	return connect(g, (struct sockaddr *)&sa, sizeof sa);
}

/* C6 a stack spill across a call.
 * EXPECT connect#1 fd <- socket#1 */
NI int c6_spill(void)
{
	volatile int v = socket(AF_INET, SOCK_STREAM, 0);

	getpid();
	return connect(v, (struct sockaddr *)&sa, sizeof sa);
}

/* C7 both arms of a branch, and a join.
 * EXPECT connect#1 fd <- socket#1 (MAY) ; connect#1 fd <- socket#2 (MAY)
 * EXPECT write#1 fd <- socket#3 ; read#1 fd <- socket#3 ; NOT read#1 <- write#1 (write is on one arm only) */
NI long c7_branch(void)
{
	int fd, s;
	char b[8];

	if (g_cond)
		fd = socket(AF_INET, SOCK_STREAM, 0);
	else
		fd = socket(AF_INET6, SOCK_STREAM, 0);
	connect(fd, (struct sockaddr *)&sa, sizeof sa);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (g_cond)
		write(s, "y", 1);
	return read(s, b, sizeof b);
}

/* C8 a loop.
 * EXPECT connect#1 fd <- socket#1 ; read#1 buffer <- malloc#1 */
NI long c8_loop(void)
{
	int i, fd = -1;
	char *p = malloc(64);
	long n = 0;

	for (i = 0; i < 3 && fd < 0; i++) {
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0)
			fd = -1;
	}
	for (i = 0; i < 4; i++)
		n += read(fd, p, 64);
	return n;
}

/* C9 a call and a tail call through a helper of the object.
 * EXPECT connect#1 fd <- socket#1 (through c9_conn's parameter: the summary) ; write#1 fd <- socket#1 */
NI int c9_conn(int fd)
{
	return connect(fd, (struct sockaddr *)&sa, sizeof sa);
}
NI long c9_tail(int fd)
{
	return write(fd, "z", 1);
}
NI long c9_caller(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);

	c9_conn(fd);
	return c9_tail(fd);
}

/* C10 the libc wrapper: syscall(2) called with the number.
 * EXPECT the connect node fd <- the socket node */
NI long c10_wrap(void)
{
	long fd = syscall(SYS_socket, AF_INET, SOCK_STREAM, 0);

	return syscall(SYS_connect, fd, &sa, sizeof sa);
}

/* C11 an out parameter: pipe fills fds[].
 * EXPECT write#1 fd <- pipe#1 ; read#1 fd <- pipe#1 */
NI long c11_pipe(void)
{
	int fds[2];
	char b[4];

	pipe(fds);
	write(fds[1], "p", 1);
	return read(fds[0], b, sizeof b);
}

/* C12 a store right after the call that produced the pointer (its node's site is the store's first byte under the call-end rule).
 * EXPECT store#1 buffer <- malloc#1 ; write#1 source <- malloc#1 */
struct rec { long a, b; };
NI long c12_field(void)
{
	struct rec *r = malloc(sizeof *r);

	r->a = 5;
	return write(1, r, sizeof *r);
}

/* C13 a value produced in a loop and consumed at its top on the next turn.
 * EXPECT write#1 fd <- socket#1 (MAY) and <- socket#2 (MAY); the link from socket#2 (made later in the loop) comes round the loop */
NI long c13_loop(void)
{
	int i, fd = socket(AF_INET, SOCK_STREAM, 0);
	long n = 0;

	for (i = 0; i < 3; i++) {
		n += write(fd, "l", 1);
		fd = socket(AF_INET, SOCK_DGRAM, 0);
	}
	return n;
}

int main(void)
{
	long t = 0;

	t += c1_giveroot();
	t += c2_twofd();
	t += c3_twobuf();
	t += c4_twice();
	t += c5_copy();
	t += c6_spill();
	t += c7_branch();
	t += c8_loop();
	t += c9_caller();
	t += c10_wrap();
	t += c11_pipe();
	t += c12_field();
	t += c13_loop();
	return (int)t;
}
