/*
 * xref_sweep.h - the reference map of a hand-built or fuzzed object's code, made the way the library did before the engine pushed its walk (2026-12-10).
 *
 * THE LIBRARY HAS NO SWEEP OF ITS OWN ANY MORE: the map the examiner asks is fed from the engine's walk (kof_scan_option.on_insn). A test of the library has no
 * engine, so it makes the map the one way it can - one linear decode of every executable section, fed to the library's xref table - and names the start points
 * through the library's own function (kgenome_xref_startups). It is an ORACLE for tests of kgenome_range_facts and nothing a tool may call.
 */
#ifndef TESTS_LIB_XREF_SWEEP_H
#define TESTS_LIB_XREF_SWEEP_H

#include <stdint.h>

#include <kofcore.h>
#include <kgenome_budget.h>
#include <kgenome_status.h>
#include <genotype/image/obj.h>
#include <genotype/image/elf_image.h>
#include <genotype/image/pe_image.h>
#include <celllysis/celllysis.h>
#include <celllysis/range_facts.h>
#include <celllysis/xref.h>

/* One run of the sweep over code at file offset `at`, `have` bytes, running at `va`. */
static inline void xs_run(struct kgenome_xref *map, unsigned arch, kof_buf f, uint64_t at, uint64_t have, uint64_t va)
{
	uint64_t pos, end;

	kgenome_xref_begin(map, arch);
	for (pos = at, end = at + have; pos < end; ) {
		struct kgenome_cell_insn ci;
		uint64_t rem = end - pos;
		uint32_t len = kgenome_cell_decode(arch, 0, f.p + pos, rem > UINT32_MAX ? UINT32_MAX : (uint32_t)rem, va + (pos - at), &ci);

		if (len) {
			ci.at = pos;
			kgenome_xref_feed(map, &ci);
			pos += len;
		} else {
			kgenome_xref_feed(map, NULL);       /* data in the code */
			pos++;
		}
	}
}

/* OK, TRUNCATED/OVER_BUDGET (more code than the bound, or the map full), UNSUPPORTED (not x86 or x86-64: *out NULL), BAD_INPUT (not a parsed ELF or PE), NOMEM.
 * `budget->max_steps` is the most bytes of code swept (zero: KGENOME_XREF_MAX). */
static inline enum kgenome_status xs_build(const struct kgenome_obj *obj, kof_buf file, const struct kgenome_budget *budget, struct kgenome_xref **out)
{
	uint64_t left, total = 0;
	struct kgenome_xref *map;
	uint32_t i;
	int cut = 0, caller = budget && budget->max_steps;

	*out = NULL;
	if (!obj || !obj->file_header || (obj->format != KGENOME_FMT_ELF && obj->format != KGENOME_FMT_PE))
		return KGENOME_BAD_INPUT;
	if (obj->arch != KGENOME_ARCH_X86 && obj->arch != KGENOME_ARCH_X86_64)
		return KGENOME_UNSUPPORTED;
	left = caller ? budget->max_steps : KGENOME_XREF_MAX;
	map = kgenome_xref_new();
	if (!map)
		return KGENOME_NOMEM;
	if (obj->format == KGENOME_FMT_ELF) {
		const struct kgenome_elf_info *e = kgenome_obj_elf(obj);

		if (!e->valid) {
			kgenome_xref_free(map);
			return KGENOME_BAD_INPUT;
		}
		kgenome_xref_startups(obj, file, map);
		for (i = 0; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
			const struct kgenome_elf_sec *sec = &e->sec[i];
			uint64_t at, have;

			if (!kgenome_elf_sec_is_code(sec) || !(have = kgenome_elf_sec_extent(sec, file.n, &at)))
				continue;
			total += have;
			if (have > left) {
				have = left;
				cut = 1;
			}
			left -= have;
			xs_run(map, obj->arch, file, at, have, sec->mem_addr);
		}
	} else {
		const struct kgenome_pe_info *p = kgenome_obj_pe(obj);

		if (!p->valid) {
			kgenome_xref_free(map);
			return KGENOME_BAD_INPUT;
		}
		kgenome_xref_startups(obj, file, map);
		for (i = 0; i < p->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			const struct kgenome_pe_sec *sec = &p->sec[i];
			uint64_t at, have;

			if (!kgenome_pe_sec_is_code(p, sec) || !(have = kgenome_pe_sec_extent(sec, file.n, &at)))
				continue;
			total += have;
			if (have > left) {
				have = left;
				cut = 1;
			}
			left -= have;
			xs_run(map, obj->arch, file, at, have, p->image_base + sec->mem_rva);
		}
	}
	*out = map;
	if (cut || total > (caller ? budget->max_steps : (uint64_t)KGENOME_XREF_MAX) || kgenome_xref_full(map))
		return caller ? KGENOME_OVER_BUDGET : KGENOME_TRUNCATED;
	return KGENOME_OK;
}

#endif /* TESTS_LIB_XREF_SWEEP_H */
