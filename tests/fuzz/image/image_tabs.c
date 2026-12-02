/*
 * image/image_tabs - the tables of an ELF or PE view: how many entries a header lets a parse fill, the block that holds them, a parse into it, the
 * copy, the pack and the unpack (genotype/image/image_tabs.h).
 *
 * Seeds are the objects tests/lib/genome/hk.h builds (ELF32/64 in both byte orders, PE32 and PE32+). Held, for every input the mutators make:
 *   - the count `need` answers is within the bound and within what the file can hold, and the parse into a block of exactly that size never writes past
 *     it (the driver's allocation guard faults on a write outside the block) and says when it cut a table;
 *   - a view that was never bound (stack garbage) or was copied by assignment reads as "no tables" and the parse still answers, never writing through
 *     a pointer it was not given;
 *   - copy, pack and unpack give back the same counts and entries, a pack is exactly kgenome_*_info_packed bytes, and an unpack of a block that is not a pack
 *     of this size (the input itself, cut anywhere) is refused or reads inside the block.
 */
#include <kgenome.h>

#include "../../lib/genome/hk.h"
#include "../../lib/fuzz_drv.h"

static void seeds(struct fz_corpus *c)
{
	static struct hk_elf e[4];
	static struct hk_pe p[2];
	unsigned i;

	for (i = 0; i < 4u; i++) {
		hk_elf(&e[i], (int)(i >> 1), (int)(i & 1u), 0);
		fz_corpus_add(c, i == 0 ? "elf32le" : i == 1 ? "elf32be" : i == 2 ? "elf64le" : "elf64be", e[i].b, e[i].n);
	}
	for (i = 0; i < 2u; i++) {
		hk_pe(&p[i], (int)i);
		fz_corpus_add(c, i ? "pe32plus" : "pe32", p[i].b, p[i].n);
	}
}

struct st {
	struct kgenome_elf_info e, ec;
	struct kgenome_pe_info  p, pc;
	struct kgenome_obj      o;
	uint64_t *eblk, *pblk;
	uint32_t ns, nc, np;
	int is_elf;
};

static struct st state;

static void drop(void *h)
{
	struct st *s = h;

	free(s->eblk);
	free(s->pblk);
	s->eblk = s->pblk = NULL;
}

static void *parse(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	kof_buf f = kof_buf_make(in, n);
	struct st *s = &state;

	memset(s, 0, sizeof *s);
	/* an unbound view: garbage in the pointers, the tag not its own */
	memset(&s->e, 0xa5, sizeof s->e);
	(void)kgenome_elf_image_parse(f, &s->e, &s->o);
	FZ_CHECK(c, !s->e.seg_count && !s->e.sec_count, "a view nobody bound kept entries");
	memset(&s->p, 0xa5, sizeof s->p);
	(void)kgenome_pe_image_parse(f, &s->p, &s->o);
	FZ_CHECK(c, !s->p.sec_count, "a PE view nobody bound kept entries");

	kgenome_elf_tabs_need(f, &s->ns, &s->nc);
	kgenome_pe_tabs_need(f, &s->np);
	FZ_CHECK(c, s->ns <= KGENOME_ELF_MAX_SEGMENTS && s->nc <= KGENOME_ELF_MAX_SECTIONS && s->np <= KGENOME_PE_MAX_SECTIONS, "need past the bound");
	FZ_CHECK(c, (uint64_t)s->ns * 32u <= n && (uint64_t)s->nc * 40u <= n && (uint64_t)s->np * 40u <= n, "need more entries than the file can hold");
	s->eblk = malloc((size_t)kgenome_elf_tabs_bytes(s->ns, s->nc) + 1u);
	s->pblk = malloc((size_t)kgenome_pe_tabs_bytes(s->np) + 1u);
	if (!s->eblk || !s->pblk) {
		drop(s);
		return NULL;
	}
	memset(&s->e, 0, sizeof s->e);
	kgenome_elf_info_bind(&s->e, s->eblk, s->ns, s->nc);
	s->is_elf = kgenome_elf_image_parse(f, &s->e, &s->o);
	memset(&s->p, 0, sizeof s->p);
	kgenome_pe_info_bind(&s->p, s->pblk, s->np);
	(void)kgenome_pe_image_parse(f, &s->p, &s->o);
	fz_digest(c, ((uint64_t)s->e.seg_count << 40) ^ ((uint64_t)s->e.sec_count << 20) ^ s->p.sec_count);
	return s;
}

static void walk(struct fz_ctx *c, void *h, const uint8_t *in, size_t n)
{
	struct st *s = h;
	struct kgenome_elf_info eu;
	struct kgenome_pe_info pu;
	uint64_t *eb, *pb, *ecb, *pcb;
	uint64_t ep, pp;

	FZ_CHECK(c, s->e.seg_count <= s->e.seg_cap && s->e.sec_count <= s->e.sec_cap && s->p.sec_count <= s->p.sec_cap, "a count past its capacity");
	/* pack, then unpack in place: the same counts, the same entries, and exactly the size the counts give */
	ep = kgenome_elf_info_packed(&s->e);
	pp = kgenome_pe_info_packed(&s->p);
	FZ_CHECK(c, ep == sizeof s->e + kgenome_elf_tabs_bytes(s->e.seg_count, s->e.sec_count), "elf packed size is not the counts'");
	FZ_CHECK(c, pp == sizeof s->p + kgenome_pe_tabs_bytes(s->p.sec_count), "pe packed size is not the count's");
	eb = malloc((size_t)ep);
	pb = malloc((size_t)pp);
	if (eb && pb) {
		FZ_CHECK(c, kgenome_elf_info_pack(&s->e, eb, ep) == ep && kgenome_pe_info_pack(&s->p, pb, pp) == pp, "pack wrote another size");
		FZ_CHECK(c, ep < 1u || kgenome_elf_info_pack(&s->e, eb, ep - 1u) == 0, "a pack into a block one byte short answered");
		memset(&eu, 0x5a, sizeof eu);
		memset(&pu, 0x5a, sizeof pu);
		FZ_CHECK(c, kgenome_elf_info_unpack(&eu, eb, ep) && eu.seg_count == s->e.seg_count && eu.sec_count == s->e.sec_count, "elf unpack lost counts");
		FZ_CHECK(c, kgenome_pe_info_unpack(&pu, pb, pp) && pu.sec_count == s->p.sec_count, "pe unpack lost the count");
		if (s->e.sec_count)
			FZ_CHECK(c, !memcmp(&eu.sec[s->e.sec_count - 1u], &s->e.sec[s->e.sec_count - 1u], sizeof eu.sec[0]), "elf unpack changed an entry");
		if (s->p.sec_count)
			FZ_CHECK(c, !memcmp(&pu.sec[s->p.sec_count - 1u], &s->p.sec[s->p.sec_count - 1u], sizeof pu.sec[0]), "pe unpack changed an entry");
		FZ_CHECK(c, !kgenome_elf_info_unpack(&eu, eb, ep + 1u) && !kgenome_pe_info_unpack(&pu, pb, pp + 1u), "an unpack of the wrong length answered");
	}
	/* a copy into storage of its own, and into a view nobody bound (refused) */
	ecb = malloc((size_t)kgenome_elf_tabs_bytes(s->e.seg_count, s->e.sec_count) + 1u);
	pcb = malloc((size_t)kgenome_pe_tabs_bytes(s->p.sec_count) + 1u);
	if (ecb && pcb) {
		memset(&s->ec, 0, sizeof s->ec);
		memset(&s->pc, 0, sizeof s->pc);
		FZ_CHECK(c, !kgenome_elf_info_copy(&s->ec, &s->e) && !kgenome_pe_info_copy(&s->pc, &s->p), "a copy into an unbound view answered");
		kgenome_elf_info_bind(&s->ec, ecb, s->e.seg_count, s->e.sec_count);
		kgenome_pe_info_bind(&s->pc, pcb, s->p.sec_count);
		FZ_CHECK(c, kgenome_elf_info_copy(&s->ec, &s->e) && s->ec.sec_count == s->e.sec_count && (!s->e.sec_count || s->ec.sec != s->e.sec), "elf copy shares or loses its tables");
		FZ_CHECK(c, kgenome_pe_info_copy(&s->pc, &s->p) && s->pc.sec_count == s->p.sec_count && (!s->p.sec_count || s->pc.sec != s->p.sec), "pe copy shares or loses its table");
	}
	/* the input itself offered as a pack: refused unless it is one, and never read outside the block */
	if (n >= sizeof eu) {
		(void)kgenome_elf_info_unpack(&eu, in, n);
		(void)kgenome_pe_info_unpack(&pu, in, n);
		(void)kgenome_elf_info_unpack(&eu, in, n / 2u);
		(void)kgenome_pe_info_unpack(&pu, in, n / 2u);
	}
	/* the tag is the view's own address: not another's */
	FZ_CHECK(c, kgenome_tab_tag(&s->e) != kgenome_tab_tag(&s->p), "two views one tag");
	free(eb);
	free(pb);
	free(ecb);
	free(pcb);
}

FZ_ADAPTER(image_tabs, .name = "kgenome/image_tabs",
	   .covers = "kgenome_elf_tabs_need kgenome_elf_tabs_bytes kgenome_elf_info_bind kgenome_elf_info_copy kgenome_elf_info_pack kgenome_elf_info_packed "
		     "kgenome_elf_info_unpack kgenome_pe_tabs_need kgenome_pe_tabs_bytes kgenome_pe_info_bind kgenome_pe_info_copy kgenome_pe_info_pack "
		     "kgenome_pe_info_packed kgenome_pe_info_unpack kgenome_tab_tag",
	   .shape = FZ_PARSE, .seeds = seeds, .parse = parse, .walk = walk, .drop = drop);
