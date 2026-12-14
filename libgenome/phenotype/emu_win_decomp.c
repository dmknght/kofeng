/*
 * emu_win_decomp.c - RtlDecompressBuffer (ntdll): the guest asks for a stream to be decoded.
 *
 * The emulator does not decode it: it hands the request to the caller (kgenome_emu_set_events, `decomp`) and answers what
 * the caller answered. A run with no caller answers 0 as every name with no behaviour does (emu_win_names.c).
 *
 *   NTSTATUS RtlDecompressBuffer(USHORT Format, PUCHAR Out, ULONG OutSize, PUCHAR In, ULONG InSize, PULONG FinalSize)
 */
#include "emu_win_private.h"

#define STATUS_UNSUPPORTED_COMPRESSION 0xc000025full
#define STATUS_BAD_COMPRESSION_BUFFER  0xc0000242ull

uint64_t kgenome_emu_win_rtl_decompress(struct kgenome_emu *e)
{
	struct kgenome_emu_decomp_req rq;
	uint64_t fin = kgenome_emu_win_arg(e, 5);
	uint32_t n32;
	int r;

	memset(&rq, 0, sizeof rq);
	rq.format = (uint32_t)(kgenome_emu_win_arg(e, 0) & 0xffffu);
	rq.dst = kgenome_emu_win_arg(e, 1);
	rq.dst_cap = kgenome_emu_win_arg(e, 2) & 0xffffffffu;
	rq.src = kgenome_emu_win_arg(e, 3);
	rq.src_n = kgenome_emu_win_arg(e, 4) & 0xffffffffu;
	if (!e->lay)
		return 0;
	r = kgenome_emu_lay_decomp(e, &rq);
	if (r == 0)
		return STATUS_UNSUPPORTED_COMPRESSION;
	if (r < 0)
		return STATUS_BAD_COMPRESSION_BUFFER;
	n32 = (uint32_t)rq.produced;
	if (fin)
		kgenome_emu_mem_wr(e, fin, &n32, 4u);
	return 0;
}
