/*
 * pe_kind.c - WHAT A PE IMAGE IS, AND WHERE THE LOADER WOULD START IT: decided once, at the end of the parse
 * (kgenome_pe_kind_decide, called by kgenome_pe_image_parse), and carried by the view (kgenome_pe_info.kind, .starts).
 * The PE half of elf_kind.c; the same shape (probe, pure selector, product), its own table, because what a PE says
 * about itself is not what an ELF says.
 *
 * THE KIND (kgenome_pe_kind_select; first row that matches wins):
 *
 *   subsystem  IMAGE_FILE_DLL  CLI header ILONLY   kind
 *   ---------  --------------  -----------------   -----------
 *   NATIVE     -               -                   SYS          (a driver is also flagged a DLL: the subsystem first)
 *   other      yes             yes                 MANAGED_DLL
 *   other      no              yes                 MANAGED_EXE
 *   other      yes             no                  DLL          (a mixed-mode C++/CLI image holds native code: native kind)
 *   other      no              no                  EXE
 *   (an image that did not parse is NONE)
 *
 * The prefilter's subtype axis (KGENOME_PE_EXE / DLL / SYS, what a signature declares and a pack stores) is a function of
 * the kind (kgenome_pe_kind_axis), so the two cannot disagree.
 *
 * THE STARTS (kgenome_pe_kind_decide; v[0] is where an emulated run starts):
 *
 *   kind                    order of the list
 *   ----------------------  ---------------------------------------------------------------
 *   EXE, DLL                ENTRY (AddressOfEntryPoint != 0: DllMain for a DLL), TLS callbacks
 *   SYS                     ENTRY (DriverEntry); the kernel calls no TLS callback of a driver
 *   MANAGED_EXE / _DLL      (none) - TODO(owner): decided 2026-11-23 that an IL-only image has no native start: the
 *                           loader hands it to the runtime (mscoree) and does not run AddressOfEntryPoint; the
 *                           alternative is to list the entry stub (`jmp [_CorExeMain]`) as before
 *
 * The entry is listed first because that is where the run has always started; the loader calls the TLS callbacks before
 * it, so a DLL with entry 0 and a callback (the shape a resource DLL never has) starts at its callback. An entry of 0 is a
 * resource-only DLL's statement, legitimate, and not a start. The callbacks are read by the ONE reader of the TLS array
 * (kgenome_pe_tls_callbacks, fntab_pe_tls.c).
 */
#include <string.h>

#include <kofcore.h>
#include <genotype/image/pe_types.h>
#include "pe_image.h"
#include "fntab_private.h"
#include "obj.h"

#define COMIMAGE_FLAGS_ILONLY 0x1u

enum kgenome_pe_kind kgenome_pe_kind_select(const struct kgenome_pe_kind_probe *p)
{
	if (!p || !p->valid)
		return KGENOME_PE_K_NONE;
	if (p->subsystem_native)
		return KGENOME_PE_K_SYS;
	if (p->clr_ilonly)
		return p->dll ? KGENOME_PE_K_MANAGED_DLL : KGENOME_PE_K_MANAGED_EXE;
	return p->dll ? KGENOME_PE_K_DLL : KGENOME_PE_K_EXE;
}

unsigned kgenome_pe_kind_axis(unsigned k)
{
	switch (k) {
	case KGENOME_PE_K_SYS:         return KGENOME_PE_SYS;
	case KGENOME_PE_K_DLL:
	case KGENOME_PE_K_MANAGED_DLL: return KGENOME_PE_DLL;
	default:                       return KGENOME_PE_EXE;
	}
}

const char *kgenome_pe_kind_name(unsigned k)
{
	static const char *const nm[KGENOME_PE_K_COUNT] = {
		"none", "exe", "dll", "driver", "managed-exe", "managed-dll"
	};

	return k < KGENOME_PE_K_COUNT ? nm[k] : "-";
}

static int add_tls(void *user, uint64_t rva, uint64_t off)
{
	(void)off;
	return kgenome_starts_add(user, rva, KGENOME_START_TLS, 0);
}

void kgenome_pe_kind_decide(kof_buf file, struct kgenome_pe_info *p)
{
	struct kgenome_pe_kind_probe pr;
	int cut = 0;

	if (!p)
		return;
	memset(&p->starts, 0, sizeof p->starts);
	memset(&pr, 0, sizeof pr);
	pr.valid = p->valid != 0;
	pr.subsystem_native = p->subsystem == KGENOME_PE_SUBSYS_NATIVE;
	pr.dll = (p->characteristics & KGENOME_PE_CHAR_DLL) != 0;
	pr.clr_ilonly = p->clr_len != 0 && (p->clr_flags & COMIMAGE_FLAGS_ILONLY);
	p->kind = (uint8_t)kgenome_pe_kind_select(&pr);
	switch (p->kind) {
	case KGENOME_PE_K_EXE:
	case KGENOME_PE_K_DLL:
		if (p->entry_rva)
			(void)kgenome_starts_add(&p->starts, p->entry_rva, KGENOME_START_ENTRY, 0);
		kgenome_pe_tls_callbacks(file, p, add_tls, &p->starts, &p->starts.n_bad, &cut);
		if (cut)
			p->starts.cut = 1;
		break;
	case KGENOME_PE_K_SYS:
		if (p->entry_rva)
			(void)kgenome_starts_add(&p->starts, p->entry_rva, KGENOME_START_ENTRY, 0);
		break;
	default:
		/* TODO(owner): an IL-only image has no native start (default applied 2026-11-23, see the table above); the
		 * alternative is to list AddressOfEntryPoint (the `jmp [_CorExeMain]` stub) as an EXE's. */
		break;
	}
}
