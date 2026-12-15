/*
 * emu_raw - bytes that are not a PE or an ELF are run (kgenome_emu_unp_build_raw, emu_unpack_raw.c).
 *
 * Owner, 2026-12-15: the emulator ran only a PE or an ELF, so shellcode and a payload a decoder took out were never run.
 * The rows:
 *   W  a Windows process: gs:[0x60] is the PEB, its Ldr the loader list, and its first entry the host program, whose
 *      header has no export table (a resolver's walk reads it and moves on); a `ret` from the payload ends at the sentinel.
 *   L  a Linux process: exit(7) is an exit; the same bytes in a Windows process are an NT service and are refused (one
 *      system per process: kgenome_emu_win_direct_syscall) - the case that made `os` a field of the request.
 *   S  the object's table of guest addresses: the bytes are at their va, the entry is a file offset through it.
 *   R  refusals: no bytes, a width the interpreter has not, an entry past the bytes.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <kgenome.h>
#include <phenotype/emu.h>
#include <phenotype/emu_unpack.h>

static int fails;
#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static uint64_t rd64(struct kgenome_emu *e, uint64_t va)
{
	uint8_t b[8] = { 0 };
	uint64_t v = 0;
	unsigned i;

	(void)kgenome_emu_read(e, va, b, sizeof b);
	for (i = 0; i < 8; i++)
		v |= (uint64_t)b[i] << (8u * i);
	return v;
}

static struct kgenome_emu *run(const uint8_t *code, uint64_t n, unsigned bits, enum kgenome_emu_unp_os os,
			       const struct kgenome_vseg *seg, uint32_t n_seg, uint64_t entry_off, struct kgenome_emu_unp_report *rep)
{
	const struct kgenome_emu_unp_raw_req rq = { .file = code, .n = n, .bits = bits, .os = os, .seg = seg, .n_seg = n_seg,
						    .entry_off = entry_off, .rep = rep };

	return kgenome_emu_unp_go(kgenome_emu_unp_build_raw(&rq), rep);
}

/* mov rax, gs:[0x60]; mov rbx, [rax+0x18]; mov rcx, [rbx+0x20] (InMemoryOrder.Flink); mov rdx, [rcx+0x20] (DllBase); ret */
static const uint8_t peb_walk[] = { 0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0,  0x48, 0x8b, 0x58, 0x18,
				    0x48, 0x8b, 0x4b, 0x20,  0x48, 0x8b, 0x51, 0x20,  0xc3 };
/* mov eax, 60; mov edi, 7; syscall */
static const uint8_t lin_exit[] = { 0xb8, 0x3c, 0, 0, 0, 0xbf, 7, 0, 0, 0, 0x0f, 0x05 };

static void row_w(void)
{
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu *e = run(peb_walk, sizeof peb_walk, 64, KGENOME_EMU_UNP_OS_WINDOWS, NULL, 0, KGENOME_NA, &rep);
	uint64_t host;

	CK(e != NULL);
	if (!e)
		return;
	host = kgenome_emu_get_reg(e, KGENOME_EMU_RDX);
	printf("  W: stop=%s insn=%llu peb=%#llx ldr=%#llx first=%#llx\n", kgenome_emu_stop_name(rep.stop), (unsigned long long)rep.insn,
	       (unsigned long long)kgenome_emu_get_reg(e, KGENOME_EMU_RAX), (unsigned long long)kgenome_emu_get_reg(e, KGENOME_EMU_RBX),
	       (unsigned long long)host);
	CK(rep.entry == KGENOME_EMU_UNP_RAW_BASE && rep.base == KGENOME_EMU_UNP_RAW_BASE);
	CK(kgenome_emu_get_reg(e, KGENOME_EMU_RAX) != 0 && kgenome_emu_get_reg(e, KGENOME_EMU_RBX) != 0);
	CK(host != 0 && host != KGENOME_EMU_UNP_RAW_BASE);            /* the host program, not the payload */
	{
		uint8_t mz[2] = { 0 };
		uint64_t lf;

		CK(kgenome_emu_read(e, host, mz, 2) && mz[0] == 'M' && mz[1] == 'Z');
		lf = rd64(e, host + 0x3cu) & 0xffffffffu;
		CK(lf == 0x40u && rd64(e, host + lf + 24u + 112u) == 0);  /* PE32+ export directory: none */
	}
	CK(rep.stop == KGENOME_EMU_STOP_FAULT && rep.insn == 5u);       /* the `ret` to the sentinel ends it */
	kgenome_emu_free(e);

	/* the same walk in a Linux process: there is no thread block, gs is 0 */
	e = run(peb_walk, sizeof peb_walk, 64, KGENOME_EMU_UNP_OS_LINUX, NULL, 0, KGENOME_NA, &rep);
	CK(e != NULL);
	if (e) {
		printf("  W on Linux: stop=%s insn=%llu\n", kgenome_emu_stop_name(rep.stop), (unsigned long long)rep.insn);
		CK(kgenome_emu_get_reg(e, KGENOME_EMU_RDX) == 0 || rep.insn < 5u);
		kgenome_emu_free(e);
	}
}

static void row_l(void)
{
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu *e;
	unsigned k;
	static const enum kgenome_emu_unp_os linux_like[2] = { KGENOME_EMU_UNP_OS_LINUX, KGENOME_EMU_UNP_OS_UNKNOWN };

	for (k = 0; k < 2u; k++) {
		e = run(lin_exit, sizeof lin_exit, 64, linux_like[k], NULL, 0, KGENOME_NA, &rep);
		CK(e != NULL && rep.stop == KGENOME_EMU_STOP_EXIT);
		printf("  L os=%u: stop=%s\n", (unsigned)linux_like[k], kgenome_emu_stop_name(rep.stop));
		kgenome_emu_free(e);
	}
	e = run(lin_exit, sizeof lin_exit, 64, KGENOME_EMU_UNP_OS_WINDOWS, NULL, 0, KGENOME_NA, &rep);
	CK(e != NULL && rep.stop != KGENOME_EMU_STOP_EXIT);             /* an NT service number, refused */
	printf("  L on Windows: stop=%s\n", kgenome_emu_stop_name(rep.stop));
	kgenome_emu_free(e);
}

static void row_s(void)
{
	uint8_t buf[0x40];
	const struct kgenome_vseg seg[2] = { { 0x00, 0x20, 0x00a00000u }, { 0x20, 0x20, 0x00500000u } };
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu *e;
	uint8_t got[sizeof lin_exit];

	memset(buf, 0xcc, sizeof buf);
	memcpy(buf + 0x24, lin_exit, sizeof lin_exit);
	e = run(buf, sizeof buf, 64, KGENOME_EMU_UNP_OS_LINUX, seg, 2, 0x24, &rep);
	CK(e != NULL);
	if (!e)
		return;
	printf("  S: entry=%#llx base=%#llx stop=%s\n", (unsigned long long)rep.entry, (unsigned long long)rep.base,
	       kgenome_emu_stop_name(rep.stop));
	CK(rep.entry == 0x00500004u && rep.base == 0x00500000u && rep.stop == KGENOME_EMU_STOP_EXIT);
	CK(kgenome_emu_read(e, 0x00500004u, got, sizeof got) && !memcmp(got, lin_exit, sizeof got));
	CK(kgenome_emu_read(e, 0x00a00000u, got, 1) && got[0] == 0xcc);
	kgenome_emu_free(e);
}

static void row_r(void)
{
	struct kgenome_emu_unp_report rep;
	const struct kgenome_emu_unp_raw_req none = { .file = lin_exit, .n = 0, .bits = 64 };
	const struct kgenome_emu_unp_raw_req wide = { .file = lin_exit, .n = sizeof lin_exit, .bits = 16 };

	CK(kgenome_emu_unp_build_raw(NULL) == NULL);
	CK(kgenome_emu_unp_build_raw(&none) == NULL);
	CK(kgenome_emu_unp_build_raw(&wide) == NULL);
	CK(run(lin_exit, sizeof lin_exit, 64, KGENOME_EMU_UNP_OS_LINUX, NULL, 0, sizeof lin_exit, &rep) == NULL);
	CK(rep.refused == KGENOME_EMU_UNP_REFUSED_PAST_BYTES);
}

int main(void)
{
	row_w();
	row_l();
	row_s();
	row_r();
	printf(fails ? "emu_raw: %d failure(s)\n" : "emu_raw: ok%.0d\n", fails);
	return fails ? 1 : 0;
}
