/*
 * objctx_emu_obs.c - THE BEHAVIOUR PROFILE OF A FORCED RUN (design kofeng-emulator-events-v1, step 1): the engine's side
 * of the emulator's read-only observer (phenotype/emu_obs.h). One profile a run, made when the run's events are set up
 * (oc_emu_v2_begin), filled by every observed record, closed ONCE when the run is released (oc_emu_v2_end: ended when
 * RUN_END was observed, else closed as cut), moved to the object (sc->obj.emu.prof) and published in
 * kof_result.emu_profile. The dispatch is not consulted and not changed: the observer is told before the event callback
 * answers and answers nothing.
 *
 * GROUPS. A record is folded into the group of its KEY - kind, subkind, interface, id, model, capability and its flags, the
 * place (pc, src), the regions (from, to), the record's flags, code, mechanism and text, and per kind what tells two
 * behaviours apart: an EXEC's region (two generations of one address are two groups), an EXEC or MEMORY page's permission, an
 * EXCEPTION handler's address - compared field by field, never by its hash alone. What is NOT in the key is counted or kept
 * from the first event: the outcome (a call site that succeeds and then fails is one group with both counts), an
 * allocation's address and record (a loop of allocations is one group), an exception's id. A CALL is grouped at its
 * LEAVE (the record that carries both the arguments and the answer); its ENTER is counted as started, not as a behaviour.
 * RUN_END is never a group: the profile's own fields say it, so it cannot be dropped. A text longer than the group keeps
 * is cut (text_cut) and keyed by what is kept.
 *
 * BOUNDS (cost, each said): KOF_EMU_PROF_GROUPS groups (a record that would open one more is dropped[kind], `overflow`);
 * OC_PROF_PROBES probes of the index before a record is dropped the same way; counts saturate (`saturated`). Memory is
 * asked of the ledger before it is taken (oc_scan_room) and charged (scan_charge); a refusal is a drop, said the same way,
 * and a profile that cannot be made at all is a limit on the object (oc_scan_limit).
 */
#include "objctx_int.h"
#include <celllysis/disasm.h>
#include <celllysis/arch.h>
#include "../kofcore/kofdebug.h"

/* The host's spelling is the emulator's value. */
_Static_assert(KOF_EMU_OBS_CALL == KGENOME_EMU_OBS_CALL && KOF_EMU_OBS_MEMORY == KGENOME_EMU_OBS_MEMORY &&
	       KOF_EMU_OBS_EXEC == KGENOME_EMU_OBS_EXEC && KOF_EMU_OBS_IMAGE == KGENOME_EMU_OBS_IMAGE &&
	       KOF_EMU_OBS_IO == KGENOME_EMU_OBS_IO && KOF_EMU_OBS_SEGMENT == KGENOME_EMU_OBS_SEGMENT &&
	       KOF_EMU_OBS_EXCEPTION == KGENOME_EMU_OBS_EXCEPTION && KOF_EMU_OBS_RUN_END == KGENOME_EMU_OBS_RUN_END &&
	       KOF_EMU_OBS_KINDS == KGENOME_EMU_OBS_KINDS, "kofemuprof.h kinds follow emu_obs.h");
_Static_assert(KOF_EMU_OBS_EXEC_HANDOFF == KGENOME_EMU_OBS_EXEC_HANDOFF && KOF_EMU_OBS_EXEC_LAYER == KGENOME_EMU_OBS_EXEC_LAYER &&
	       KOF_EMU_OBS_EXEC_ENTER == KGENOME_EMU_OBS_EXEC_ENTER && KOF_EMU_OBS_EXEC_REWRITTEN == KGENOME_EMU_OBS_EXEC_REWRITTEN &&
	       KOF_EMU_OBS_MEM_ALLOC == KGENOME_EMU_OBS_MEM_ALLOC && KOF_EMU_OBS_MEM_PROTECT == KGENOME_EMU_OBS_MEM_PROTECT &&
	       KOF_EMU_OBS_MEM_FREE == KGENOME_EMU_OBS_MEM_FREE && KOF_EMU_OBS_IMG_LOAD == KGENOME_EMU_OBS_IMG_LOAD &&
	       KOF_EMU_OBS_IMG_QUERY == KGENOME_EMU_OBS_IMG_QUERY && KOF_EMU_OBS_IMG_RESOLVE == KGENOME_EMU_OBS_IMG_RESOLVE &&
	       KOF_EMU_OBS_IO_EXPORT == KGENOME_EMU_OBS_IO_EXPORT && KOF_EMU_OBS_SEG_BASE == KGENOME_EMU_OBS_SEG_BASE &&
	       KOF_EMU_OBS_SEG_SELECTOR == KGENOME_EMU_OBS_SEG_SELECTOR && KOF_EMU_OBS_SEG_ACCESS == KGENOME_EMU_OBS_SEG_ACCESS &&
	       KOF_EMU_OBS_EXC_RAISED == KGENOME_EMU_OBS_EXC_RAISED && KOF_EMU_OBS_EXC_HANDLER == KGENOME_EMU_OBS_EXC_HANDLER &&
	       KOF_EMU_OBS_EXC_RESUMED == KGENOME_EMU_OBS_EXC_RESUMED && KOF_EMU_OBS_EXC_DECLINED == KGENOME_EMU_OBS_EXC_DECLINED &&
	       KOF_EMU_OBS_EXC_FAULT_END == KGENOME_EMU_OBS_EXC_FAULT_END, "kofemuprof.h subkinds follow emu_obs.h");
_Static_assert(KOF_EMU_X_STACK == KGENOME_EMU_OBS_X_STACK && KOF_EMU_X_DYNAMIC == KGENOME_EMU_OBS_X_DYNAMIC &&
	       KOF_EMU_X_IMAGE == KGENOME_EMU_OBS_X_IMAGE && KOF_EMU_X_OTHER == KGENOME_EMU_OBS_X_OTHER &&
	       KOF_EMU_X_WRITTEN == KGENOME_EMU_OBS_X_WRITTEN && KOF_EMU_X_WRITTEN_PAGE == KGENOME_EMU_OBS_X_WRITTEN_PAGE &&
	       KOF_EMU_X_SELF_MODIFIED == KGENOME_EMU_OBS_X_SELF_MODIFIED && KOF_EMU_X_BYTES_KNOWN == KGENOME_EMU_OBS_X_BYTES_KNOWN &&
	       KOF_EMU_X_IMAGE_HEAD == KGENOME_EMU_OBS_X_IMAGE_HEAD && KOF_EMU_M_IMAGE_HEAD == KGENOME_EMU_OBS_M_IMAGE_HEAD &&
	       KOF_EMU_M_FILE == KGENOME_EMU_OBS_M_FILE && KOF_EMU_M_HOST == KGENOME_EMU_OBS_M_HOST &&
	       KOF_EMU_M_EXEC_NOW == KGENOME_EMU_OBS_M_EXEC_NOW && KOF_EMU_M_WRITTEN_BEFORE == KGENOME_EMU_OBS_M_WRITTEN_BEFORE &&
	       KOF_EMU_M_STACK == KGENOME_EMU_OBS_M_STACK && KOF_EMU_M_IN_ALLOC == KGENOME_EMU_OBS_M_IN_ALLOC &&
	       KOF_EMU_M_IN_IMAGE == KGENOME_EMU_OBS_M_IN_IMAGE && KOF_EMU_C_WRITTEN == KGENOME_EMU_OBS_C_WRITTEN &&
	       KOF_EMU_C_WIDE == KGENOME_EMU_OBS_C_WIDE && KOF_EMU_C_RESOLVED == KGENOME_EMU_OBS_C_RESOLVED &&
	       KOF_EMU_C_DNS_QUERY == KGENOME_EMU_OBS_C_DNS_QUERY && KOF_EMU_C_CALLEE == KGENOME_EMU_OBS_C_CALLEE &&
	       KOF_EMU_C_OUT == KGENOME_EMU_OBS_C_OUT && KOF_EMU_C_CUT == KGENOME_EMU_OBS_C_CUT &&
	       KOF_EMU_TEXT_MAX == KGENOME_EMU_OBS_TEXT_MAX && KOF_EMU_DATA_MAX == KGENOME_EMU_OBS_DATA_MAX &&
	       KOF_EMU_D_PRINTED == KGENOME_EMU_OBS_D_PRINTED && KOF_EMU_D_BUILT == KGENOME_EMU_OBS_D_BUILT &&
	       KOF_EMU_D_WRITTEN == KGENOME_EMU_OBS_D_WRITTEN,
	       "kofemuprof.h flags follow emu_obs.h");
_Static_assert(KOF_EMU_E_VEH == KGENOME_EMU_OBS_E_VEH && KOF_EMU_E_SEH == KGENOME_EMU_OBS_E_SEH &&
	       KOF_EMU_E_TABLE == KGENOME_EMU_OBS_E_TABLE && KOF_EMU_E_TOP == KGENOME_EMU_OBS_E_TOP &&
	       KOF_EMU_E_SIGNAL == KGENOME_EMU_OBS_E_SIGNAL && KOF_EMU_E_RAISE == KGENOME_EMU_OBS_E_RAISE &&
	       KOF_EMU_E_LOOP == KGENOME_EMU_OBS_E_LOOP && KOF_EMU_I_RESIDENT == KGENOME_EMU_OBS_I_RESIDENT &&
	       KOF_EMU_I_NO_IMAGE == KGENOME_EMU_OBS_I_NO_IMAGE && KOF_EMU_I_ABSENT == KGENOME_EMU_OBS_I_ABSENT &&
	       KOF_EMU_I_SELF == KGENOME_EMU_OBS_I_SELF && KOF_EMU_I_MISS == KGENOME_EMU_OBS_I_MISS,
	       "kofemuprof.h mechanisms follow emu_obs.h");
_Static_assert(KOF_EMU_ABI_WINAPI == KGENOME_EMU_OBS_ABI_WINAPI && KOF_EMU_ABI_WINEXPORT == KGENOME_EMU_OBS_ABI_WINEXPORT &&
	       KOF_EMU_ABI_LINUX == KGENOME_EMU_OBS_ABI_LINUX && KOF_EMU_ABI_NT_DIRECT == KGENOME_EMU_OBS_ABI_NT_DIRECT &&
	       KOF_EMU_ABI_LIBC == KGENOME_EMU_OBS_ABI_LIBC,
	       "kofemuprof.h interfaces follow emu_obs.h");
_Static_assert(KOF_EMU_MODELLED == KGENOME_EMU_OBS_MODELLED && KOF_EMU_PARTIAL == KGENOME_EMU_OBS_PARTIAL &&
	       KOF_EMU_STUB == KGENOME_EMU_OBS_STUB && KOF_EMU_UNMODELLED == KGENOME_EMU_OBS_UNMODELLED,
	       "kofemuprof.h models follow emu_obs.h");
_Static_assert(sizeof ((struct kof_emu_trace *)0)->arg == sizeof ((struct kgenome_emu_obs_ev *)0)->arg,
	       "a trace record keeps every argument");
_Static_assert(KGENOME_EMU_OBS_ARGS == sizeof ((struct kof_emu_obs_group *)0)->arg / sizeof (uint64_t), "a group keeps every argument");
_Static_assert(KOF_EMU_NET_IPV4 == KGENOME_EMU_OBS_NET_IPV4 && KOF_EMU_NET_IPV6 == KGENOME_EMU_OBS_NET_IPV6 &&
	       sizeof ((struct kof_emu_obs_group *)0)->net_addr == sizeof ((struct kgenome_emu_obs_ev *)0)->net_addr, "the peer's words");
_Static_assert(OC_EMU_CASE_NONE == 0 && OC_EMU_CASE_UNPACK == 1 && OC_EMU_CASE_DECRYPT == 2, "kof_emu_profile.emu_case's words");

_Static_assert(KOF_EMU_OBS_MEM_COPY == KGENOME_EMU_OBS_MEM_COPY &&
	       KOF_EMU_OBS_MEM_WRITE == KGENOME_EMU_OBS_MEM_WRITE && KOF_EMU_OBS_MEM_DECOMP == KGENOME_EMU_OBS_MEM_DECOMP &&
	       KOF_EMU_OBS_IO_PORT_IN == KGENOME_EMU_OBS_IO_PORT_IN && KOF_EMU_OBS_IO_PORT_OUT == KGENOME_EMU_OBS_IO_PORT_OUT &&
	       KOF_EMU_CALL_ENTER == KGENOME_EMU_OBS_ENTER && KOF_EMU_CALL_LEAVE == KGENOME_EMU_OBS_LEAVE &&
	       KOF_EMU_SUCCESS == KGENOME_EMU_OBS_SUCCESS && KOF_EMU_FAILED == KGENOME_EMU_OBS_FAILED &&
	       KOF_EMU_UNKNOWN == KGENOME_EMU_OBS_UNKNOWN && KOF_EMU_NO_RETURN == KGENOME_EMU_OBS_NO_RETURN,
	       "kofemuprof.h trace values follow emu_obs.h");

#define OC_PROF_SLOTS  (2u * KOF_EMU_PROF_GROUPS)       /* the index: twice the groups, a power of two */
#define OC_PROF_PROBES 64u
#define OC_PROF_FIRST  64u                              /* the first allocation of groups; doubled up to the bound */
#define OC_REP_MAX     16u                              /* the longest cycle of records the live stream folds (publish) */
#define OC_REP_PAY     (64u << 10)                      /* the most text and data a record may carry and still be folded */

struct oc_emu_prof {
	struct kof_emu_profile out;
	struct kof_emu_obs_group *g;
	uint32_t cap_g, cap_trace;
	struct kof_emu_trace *trace;
	uint16_t slot[OC_PROF_SLOTS];                   /* 1-based group index, 0 empty */
	uint32_t mem_call, mem_prot, mem_place;         /* the call memory was mapped, protected or copied into inside: permission, M_* */
	uint32_t img_call, img_mech;                    /* the call an image answer was given inside, and what it said (KOF_EMU_I_*) */
	uint64_t fault_va;                              /* the fault the run ended at (FAULT_END, RAISED): carried by the RUN_END row */
	uint64_t rows;                                  /* records delivered to kof_on_emu in this run: the last one's `row` (emu_send) */
	char fault_text[KOF_EMU_PROF_TEXT];
	uint64_t held;                                  /* charged to the ledger: this struct and the groups */
	uint64_t rep_held;                              /* charged to the ledger: the fold's payload copies (rep_store) */
	struct oc_emu_rep {                             /* the live stream's repeat fold (publish) */
		struct oc_emu_rep_ev {
			uint64_t hash;                  /* of `key` */
			struct kof_emu_obs_group key;   /* the record less seq, insn, call and exception index */
			struct kof_emu_obs_group one;   /* the record as it was (pend: to deliver when the cycle breaks) */
			uint8_t *pay;                   /* this slot's own copy of one's text_full and data (rep_store) */
			uint64_t pay_cap;
		} hist[OC_REP_MAX], pend[OC_REP_MAX];   /* the last records delivered (a ring, `at` the next); a cycle's held part */
		uint32_t at, n_hist;
		uint32_t k, pos;                        /* in a repeat: the cycle's length (0 none) and the next record of it expected */
		uint32_t count;                         /* whole cycles held since it began */
		uint64_t first_seq, first_insn, last_seq, last_insn;   /* of the held records */
	} rep;
};

static void sat_inc(uint32_t *c, struct kof_emu_obs_group *g)
{
	if (*c == UINT32_MAX)
		g->saturated = 1;
	else
		(*c)++;
}

/* The part of a record's fields that is keyed only for its own kind (see GROUPS above). */
static uint32_t key_region(const struct kgenome_emu_obs_ev *ev)
{
	return ev->kind == KGENOME_EMU_OBS_EXEC ? ev->region : 0u;
}

static uint32_t key_prot(const struct kgenome_emu_obs_ev *ev)
{
	return ev->kind == KGENOME_EMU_OBS_MEMORY || ev->kind == KGENOME_EMU_OBS_EXEC ? ev->prot : 0u;
}

static uint64_t key_target(const struct kgenome_emu_obs_ev *ev)
{
	return ev->kind == KGENOME_EMU_OBS_EXCEPTION ? ev->target : 0u;
}

/* The record's text as a group keeps it: at most KOF_EMU_PROF_TEXT - 1 bytes. */
static size_t key_text_len(const char *t)
{
	size_t n = 0;

	while (t && n < KOF_EMU_PROF_TEXT - 1u && t[n])
		n++;
	return n;
}

static int key_eq(const struct kof_emu_obs_group *g, const struct kgenome_emu_obs_ev *ev)
{
	const size_t n = key_text_len(ev->text);

	return g->kind == ev->kind && g->subkind == ev->subkind && g->abi == ev->abi && g->id == ev->id &&
	       g->model == ev->model && g->cap == ev->cap && g->cap_flags == ev->cap_flags && g->pc == ev->pc &&
	       g->src == ev->src && g->from_label == ev->from_label && g->to_label == ev->to_label &&
	       g->flags == ev->flags && g->code == ev->code && g->mech == ev->mech &&
	       (ev->kind != KGENOME_EMU_OBS_EXEC || g->region == ev->region) &&
	       ((ev->kind != KGENOME_EMU_OBS_MEMORY && ev->kind != KGENOME_EMU_OBS_EXEC) || g->prot == ev->prot) &&
	       (ev->kind != KGENOME_EMU_OBS_EXCEPTION || g->target == ev->target) &&
	       g->net_family == ev->net_family && g->net_port == ev->net_port &&
	       !memcmp(g->net_addr, ev->net_addr, sizeof g->net_addr) &&
	       !g->text[n] && (!n || !memcmp(g->text, ev->text, n));
}

static uint32_t key_hash(const struct kgenome_emu_obs_ev *ev)
{
	uint64_t h = 0xcbf29ce484222325ull;
	const uint64_t w[10] = { ev->kind | (uint64_t)ev->subkind << 32, ev->abi | (uint64_t)ev->id << 32,
				 ev->model | (uint64_t)ev->cap << 32 | (uint64_t)ev->cap_flags << 48, ev->pc, ev->src,
				 ev->from_label | (uint64_t)ev->to_label << 32, ev->flags | (uint64_t)ev->code << 32,
				 ev->mech | (uint64_t)key_region(ev) << 32, key_prot(ev), key_target(ev) };
	const size_t n = key_text_len(ev->text);
	unsigned i;

	for (i = 0; i < 10u; i++) {
		h ^= w[i];
		h *= 0x100000001b3ull;
		h ^= h >> 29;
	}
	for (i = 0; i < n; i++)
		h = (h ^ (uint8_t)ev->text[i]) * 0x100000001b3ull;
	h = (h ^ (ev->net_family | (uint64_t)ev->net_port << 16)) * 0x100000001b3ull;
	for (i = 0; i < sizeof ev->net_addr; i++)
		h = (h ^ ev->net_addr[i]) * 0x100000001b3ull;
	return (uint32_t)(h ^ h >> 32);
}

static void drop(struct oc_emu_prof *p, uint32_t kind)
{
	if (kind < KOF_EMU_OBS_KINDS)
		p->out.dropped[kind]++;
	p->out.overflow = 1;
}

static void group_init(struct kof_emu_obs_group *g, const struct kgenome_emu_obs_ev *ev)
{
	unsigned k;

	memset(g, 0, sizeof *g);
	g->kind = ev->kind;
	g->subkind = ev->subkind;
	g->abi = ev->abi;
	g->id = ev->id;
	g->model = ev->model;
	g->cap = ev->cap;
	g->cap_flags = ev->cap_flags;
	g->bits = (uint8_t)ev->bits;
	g->name = ev->name;
	g->module = ev->module;
	g->pc = ev->pc;
	g->src = ev->src;
	g->from_label = ev->from_label;
	g->to_label = ev->to_label;
	g->first_seq = ev->seq;
	g->first_insn = ev->insn;
	g->n_arg = ev->n_arg;
	g->arg_count_known = ev->arg_count_known;
	g->arg_known = ev->arg_known;
	g->net_arg = ev->net_arg;
	/* Only the call's arguments (arg_known, decided by the lib; the peer's place, net_arg): a register past them holds whatever
	 * it held, no report writes it, and kept here it made equal calls unequal to the repeat fold (owner, 2026-12-16, 3ff6b428:
	 * ~5000 readv(3, iov, 2) at one site split by r10, r8, r9). The run's trace keeps every register (record). */
	for (k = 0; k < KGENOME_EMU_OBS_ARGS; k++)
		g->arg[k] = (k < 8u && (ev->arg_known >> k & 1u)) || (ev->net_arg && k + 1u == ev->net_arg) ? ev->arg[k] : 0;
	g->ret_first = ev->ret;
	g->buf = ev->buf;
	g->len = ev->len;
	g->from_written = (uint8_t)(ev->from_written != 0);
	g->flags = ev->flags;
	g->region = ev->region;
	g->prot = ev->prot;
	g->code = ev->code;
	g->mech = ev->mech;
	g->exc_id = ev->exc_id;
	g->in_call = ev->in_call;
	g->va = ev->va;
	g->span = ev->span;
	g->target = ev->target;
	{
		const size_t n = key_text_len(ev->text);

		if (n)
			memcpy(g->text, ev->text, n);
		g->text_cut = (uint8_t)(n == KOF_EMU_PROF_TEXT - 1u && ev->text[n] != 0);
	}
	g->net_family = ev->net_family;
	g->net_port = ev->net_port;
	memcpy(g->net_addr, ev->net_addr, sizeof g->net_addr);
	if (ev->kind == KGENOME_EMU_OBS_EXEC && ev->via_len && ev->via_code && ev->via_len <= sizeof g->via_code) {
		g->via_at = ev->via_at;
		g->via_id = ev->via_id;
		g->via_len = ev->via_len;
		g->via_mode = ev->via_mode;
		memcpy(g->via_code, ev->via_code, ev->via_len);
	}
}

size_t kof_emu_via_text(const struct kof_emu_obs_group *g, char *buf, size_t cap)
{
	struct kgenome_disasm_req rq;
	struct kgenome_disasm_res rs;
	char t[KGENOME_DISASM_TEXT_MAX];
	size_t i, k = 0;

	if (!buf || !cap)
		return 0;
	buf[0] = 0;
	if (!g || !g->via_len || g->via_len > sizeof g->via_code || (g->via_mode != 32 && g->via_mode != 64))
		return 0;
	memset(&rq, 0, sizeof rq);
	rq.arch = g->via_mode == 64 ? KGENOME_ARCH_X86_64 : KGENOME_ARCH_X86;
	rq.p = g->via_code;
	rq.n = g->via_len;
	rq.va = g->via_at;
	rq.text = t;
	rq.cap = sizeof t;
	kgenome_disasm(&rq, &rs);
	if (rs.status != KGENOME_OK)
		return 0;
	for (i = 0; t[i] && k + 1u < cap; i++)
		if (t[i] != ' ' || (k && buf[k - 1u] != ' '))
			buf[k++] = t[i];
	while (k && buf[k - 1u] == ' ')
		k--;
	buf[k] = 0;
	return k;
}

/*
 * WHAT IS A ROW (owner, 2026-12-16: "the call is where the event really happens; the other places only collect information").
 * A record is a row when it is an event of the program, said in the words of what happened: a call whose function has a word
 * (the word is what the called function does: memcpy is mem-copy, free is mem-free), a call no model answered (the run's gap,
 * which a reader must see), control entering memory the run made (the lib's exec-memory), an exception raised, a port or an
 * export the program's own instruction made, the end. Everything else is evidence a row carries or the trace keeps: the
 * mapping, protect, copy and image answer made inside a call are the call's (attached below); stores, segment reads and
 * entering the image's own code are the program's mechanics, kept in the trace (provenance reads them); a call of a function
 * with no word (strlen, memcmp) is the trace's; the handler and the outcome of an exception are its later phases. Before,
 * every record was a row, and one memmove was three rows in three vocabularies.
 */
/* KNOWN DEFECT EMU-OBS-WRITE-ROW (2026-12-16, M) [sev M]: a store is never a row (MEMORY returns 0 here), yet writing code and running it are two
 * behaviours: the exec-memory row carries only "page writer=", not what was written (va, span) nor that the writer rewrote its own next bytes.
 * Trigger: msfvenom shikata_ga_nai ELF, 7 layers in place. Effect: 14 exec rows and no write row; the lib emitted MEM_WRITE 0x40008f+4 and
 * 0x400093+0x124 by 0x400088 (owner: "hành vi ghi và hành vi exec vẫn khác nhau"). Reproducer: kofexaminer --emu samples/msfvenom-encr/shikata_ga_nai,
 * /mnt/games/normtest/bzpack/ev_probe. Fix: a write into executable memory (image or program mapping) is a row of its own, folded per writer and range. */
static int oc_emu_row(const struct kgenome_emu_obs_ev *ev)
{
	switch (ev->kind) {
	case KGENOME_EMU_OBS_CALL:
		return ev->phase == KGENOME_EMU_OBS_LEAVE && (ev->cap != KGENOME_NUCLEO_NONE ||
		       ev->model == KGENOME_EMU_OBS_STUB || ev->model == KGENOME_EMU_OBS_UNMODELLED);
	case KGENOME_EMU_OBS_EXEC:
		return ev->cap != KGENOME_NUCLEO_NONE;
	case KGENOME_EMU_OBS_EXCEPTION:
		return ev->subkind == KGENOME_EMU_OBS_EXC_RAISED;
	case KGENOME_EMU_OBS_IO:
		return !ev->in_call;
	case KGENOME_EMU_OBS_RUN_END:
		return 1;
	default:
		return 0;
	}
}

/* What a record that is not a row tells the row it belongs to: the memory and the image answer of the call it happened in, the
 * fault the run ends at. Kept until the row comes (the call's LEAVE, RUN_END); the last one of a call is what its row says. */
static void oc_emu_collect(struct oc_emu_prof *p, const struct kgenome_emu_obs_ev *ev)
{
	if (ev->kind == KGENOME_EMU_OBS_MEMORY && ev->in_call && ev->span) {   /* span 0: the store trace's quota marker */
		p->mem_call = ev->in_call;
		p->mem_prot = ev->prot;
		p->mem_place = ev->flags;
	} else if (ev->kind == KGENOME_EMU_OBS_IMAGE && ev->in_call) {
		p->img_call = ev->in_call;
		p->img_mech = ev->mech;
	} else if (ev->kind == KGENOME_EMU_OBS_EXCEPTION &&
		   (ev->subkind == KGENOME_EMU_OBS_EXC_RAISED || ev->subkind == KGENOME_EMU_OBS_EXC_FAULT_END) && (ev->va || ev->text)) {
		size_t n = 0;

		p->fault_va = ev->va;
		while (ev->text && n < sizeof p->fault_text - 1u && ev->text[n]) {
			p->fault_text[n] = ev->text[n];
			n++;
		}
		p->fault_text[n] = 0;
	}
}

static void group_update(struct kof_emu_obs_group *g, const struct oc_emu_prof *p, const struct kgenome_emu_obs_ev *ev)
{
	/* a call of a memory word carries the memory it mapped, protected or copied into (the record inside it; the first call's) */
	if (ev->kind == KGENOME_EMU_OBS_CALL && !g->count && p->mem_call && p->mem_call == ev->call_id &&
	    KGENOME_NUCLEO_GROUP(ev->cap) == KGENOME_CG_MEM && ev->cap != KGENOME_NUCLEO_NONE) {
		g->prot = p->mem_prot;
		g->place = p->mem_place;
	}
	if (ev->kind == KGENOME_EMU_OBS_CALL && !g->count && p->img_call && p->img_call == ev->call_id)
		g->mech = p->img_mech;
	if (ev->kind == KGENOME_EMU_OBS_RUN_END && (p->fault_va || p->fault_text[0])) {
		g->va = p->fault_va;
		memcpy(g->text, p->fault_text, sizeof g->text);
	}
	sat_inc(&g->count, g);
	g->last_seq = ev->seq;
	g->last_insn = ev->insn;
	if (ev->kind == KGENOME_EMU_OBS_CALL) {
		g->ret_last = ev->ret;
		switch (ev->outcome) {
		case KGENOME_EMU_OBS_SUCCESS:   sat_inc(&g->n_success, g); break;
		case KGENOME_EMU_OBS_FAILED:    sat_inc(&g->n_failed, g); break;
		case KGENOME_EMU_OBS_NO_RETURN: sat_inc(&g->n_noret, g); break;
		default:                        sat_inc(&g->n_unknown, g); break;
		}
	}
	if (ev->stopped) {
		g->stopped = 1;
		g->stop = ev->stop;
	}
}

/*
 * THE LIVE STREAM FOLDS A REPEAT (owner, 2026-12-15: a loop printed once per iteration buried the run). A record is compared
 * with what was delivered before it, by its VALUES: the record less what differs in every event (seq, insn, the call and
 * exception indexes), its hash first and then its bytes, so a hash collision never folds two different events (a cap must not
 * delete evidence). When it equals the record k back (k = 1 .. OC_REP_MAX, the smallest), a repeat of the last k records may
 * have begun: it and the records after it are HELD while each is the next of that cycle, and a whole cycle counts one. When a
 * record breaks it (or the run ends), ONE record goes out first - `repeat` the cycles, `repeat_len` k - then the held records
 * of an unfinished cycle (they happened: delivered, not dropped), then the new record. k = 1 is "the event repeated n times".
 * Only rows are delivered (oc_emu_row): a host lists every record it is given, so a repeat never spans an event it did not show
 * (measured before rows: call4_dword_xor, "Last 2 events repeated 1 times" over two pushes the report hid).
 * Measured: 458e3e66... waits in pthread_cond_wait through a 3-record cycle (stub entry, the call, the return), 2048 lines.
 * The profile and the trace are not touched (they group on their own).
 */
static uint64_t rep_key(const struct kof_emu_obs_group *g, struct kof_emu_obs_group *key)
{
	const uint8_t *b = (const uint8_t *)key;
	uint64_t h = 1469598103934665603ull;
	size_t i;

	memcpy(key, g, sizeof *key);            /* group_init zeroed the whole record, padding included */
	key->first_seq = key->last_seq = key->first_insn = key->last_insn = 0;
	key->in_call = key->exc_id = 0;
	key->text_full = NULL;                  /* the payload is compared by its bytes, not where it lies */
	key->data = NULL;
	for (i = 0; i < sizeof *key; i++)
		h = (h ^ b[i]) * 1099511628211ull;
	for (i = 0; g->text_full && i < g->text_full_len; i++)
		h = (h ^ (uint8_t)g->text_full[i]) * 1099511628211ull;
	for (i = 0; g->data && i < g->data_len; i++)
		h = (h ^ g->data[i]) * 1099511628211ull;
	return h;
}

/* The bytes a record carries besides itself (text_full with its NUL, data). */
static uint64_t rep_pay_len(const struct kof_emu_obs_group *g)
{
	return (g->text_full ? (uint64_t)g->text_full_len + 1u : 0u) + (g->data ? g->data_len : 0u);
}

/* `x` into the slot `d`: the record, and its payload into the slot's own buffer (the event's is valid for the callback only).
 * 0 when the copy could not be charged or made: the slot is left as it was. */
static int rep_store(struct kof_scanner *sc, struct oc_emu_prof *p, struct oc_emu_rep_ev *d, const struct oc_emu_rep_ev *x)
{
	const uint64_t n = rep_pay_len(&x->one);
	uint8_t *pay = d->pay;
	uint64_t cap = d->pay_cap;

	if (n > cap) {
		uint8_t *nb;

		if (oc_scan_room(sc) < n - cap || !(nb = realloc(pay, (size_t)n)))
			return 0;
		scan_charge(sc, n - cap);
		p->rep_held += n - cap;
		pay = nb;
		cap = n;
	}
	d->hash = x->hash;
	d->key = x->key;
	d->one = x->one;
	d->pay = pay;
	d->pay_cap = cap;
	if (x->one.text_full) {
		memcpy(pay, x->one.text_full, (size_t)x->one.text_full_len + 1u);
		d->one.text_full = (const char *)pay;
		pay += x->one.text_full_len + 1u;
	}
	if (x->one.data) {
		memcpy(pay, x->one.data, (size_t)x->one.data_len);
		d->one.data = pay;
	}
	return 1;
}

/* The record delivered `back` records ago (1: the last), NULL when the history is shorter. */
static const struct oc_emu_rep_ev *rep_back(const struct oc_emu_prof *p, uint32_t back)
{
	if (!back || back > p->rep.n_hist)
		return NULL;
	return &p->rep.hist[(p->rep.at + OC_REP_MAX - back) % OC_REP_MAX];
}

static int rep_same(const struct oc_emu_rep_ev *a, const struct oc_emu_rep_ev *b)
{
	return a && a->hash == b->hash && !memcmp(&a->key, &b->key, sizeof a->key) &&
	       (!a->one.text_full_len || !memcmp(a->one.text_full, b->one.text_full, a->one.text_full_len)) &&
	       (!a->one.data_len || !memcmp(a->one.data, b->one.data, (size_t)a->one.data_len));
}

/* THE ONE PLACE A RECORD REACHES THE HOST: it is numbered here, so the number is the row the host prints (kofemuprof.h `row`). */
static void emu_send(struct kof_scanner *sc, struct oc_emu_prof *p, const struct kof_emu_obs_group *g)
{
	struct kof_emu_obs_group r = *g;

	r.row = ++p->rows;
	sc->emu_cb(sc->cur.name, p->out.run, &r, sc->emu_user);
}

/* Delivered, and remembered as the last record. A record whose payload could not be kept is delivered and the history is
 * forgotten: what follows it is not the repeat of what came before it. */
static void rep_deliver(struct kof_scanner *sc, struct oc_emu_prof *p, const struct oc_emu_rep_ev *x)
{
	if (!rep_store(sc, p, &p->rep.hist[p->rep.at], x)) {
		p->rep.n_hist = 0;
		emu_send(sc, p, &x->one);
		return;
	}
	p->rep.at = (p->rep.at + 1u) % OC_REP_MAX;
	if (p->rep.n_hist < OC_REP_MAX)
		p->rep.n_hist++;
	emu_send(sc, p, &x->one);
}

/* The repeat ends: its record (when a whole cycle was held), then what was held of an unfinished one. */
static void rep_flush(struct kof_scanner *sc, struct oc_emu_prof *p)
{
	const uint32_t k = p->rep.k, pos = p->rep.pos;
	const struct oc_emu_rep_ev *first = rep_back(p, k);     /* the cycle's first record: the history is not moved while held */
	uint32_t i;

	p->rep.k = p->rep.pos = 0;
	if (!k || !sc->emu_cb) {
		p->rep.count = 0;
		return;
	}
	if (p->rep.count && first) {
		struct kof_emu_obs_group r = first->key;

		r.count = r.repeat = p->rep.count;
		r.repeat_len = k;
		r.first_seq = p->rep.first_seq;
		r.first_insn = p->rep.first_insn;
		r.last_seq = p->rep.last_seq;
		r.last_insn = p->rep.last_insn;
		r.text_full = first->one.text_full;
		r.data = first->one.data;
		emu_send(sc, p, &r);
	}
	p->rep.count = 0;
	for (i = 0; i < pos; i++)
		rep_deliver(sc, p, &p->rep.pend[i]);
}

/* A record held as the next of the cycle: a whole cycle counts one. 0 when its payload could not be kept (not held). */
static int rep_hold(struct kof_scanner *sc, struct oc_emu_prof *p, const struct oc_emu_rep_ev *x)
{
	if (!rep_store(sc, p, &p->rep.pend[p->rep.pos], x))
		return 0;
	if (!p->rep.count && !p->rep.pos) {
		p->rep.first_seq = x->one.first_seq;
		p->rep.first_insn = x->one.first_insn;
	}
	p->rep.pos++;
	if (p->rep.pos == p->rep.k) {
		p->rep.pos = 0;
		p->rep.count++;
		p->rep.last_seq = x->one.last_seq;      /* the span the record says: whole cycles only */
		p->rep.last_insn = x->one.last_insn;
	}
	return 1;
}

/* What a CALL record carries for the live stream only (kofemuprof.h, APPENDED): the whole argument string and the call's
 * output, borrowed from the event for the callback. */
static void rep_payload(struct kof_emu_obs_group *g, const struct kgenome_emu_obs_ev *ev)
{
	if (ev->kind != KGENOME_EMU_OBS_CALL)
		return;
	if (ev->text && ev->text[0]) {
		const size_t n = strlen(ev->text);

		g->text_full = ev->text;
		g->text_full_len = (uint32_t)(n < UINT32_MAX ? n : UINT32_MAX);
	}
	if (ev->data_kind && ev->data) {
		g->data_kind = ev->data_kind;
		g->data = ev->data;
		g->data_len = ev->data_len;
		g->data_total = ev->data_total;
	} else if (ev->data_kind) {
		g->data_kind = ev->data_kind;   /* produced, none of it kept: the count still said */
		g->data_total = ev->data_total;
	}
}

static void publish(struct kof_scanner *sc, struct oc_emu_prof *p, const struct kgenome_emu_obs_ev *ev)
{
	struct oc_emu_rep_ev x;
	uint32_t k;

	group_init(&x.one, ev);
	group_update(&x.one, p, ev);
	rep_payload(&x.one, ev);
	x.pay = NULL;
	x.pay_cap = 0;
	x.hash = rep_key(&x.one, &x.key);
	if (ev->kind != KGENOME_EMU_OBS_RUN_END && p->rep.count < UINT32_MAX && rep_pay_len(&x.one) <= OC_REP_PAY) {
		if (p->rep.k && rep_same(rep_back(p, p->rep.k - p->rep.pos), &x)) {
			if (rep_hold(sc, p, &x))
				return;
		}
		rep_flush(sc, p);
		for (k = 1; k <= p->rep.n_hist; k++)
			if (rep_same(rep_back(p, k), &x)) {
				p->rep.k = k;           /* the last k records may be a cycle: this is its first again */
				if (rep_hold(sc, p, &x))
					return;
				p->rep.k = 0;
				break;
			}
	} else {
		rep_flush(sc, p);
		if (ev->kind != KGENOME_EMU_OBS_RUN_END)
			p->rep.n_hist = 0;      /* too large to keep for the fold: what follows does not repeat what came before */
	}
	rep_deliver(sc, p, &x);
}

/* The group of the record's key, made when new and there is room; NULL when it was dropped (said). */
static struct kof_emu_obs_group *group_of(struct kof_scanner *sc, struct oc_emu_prof *p, const struct kgenome_emu_obs_ev *ev)
{
	uint32_t i = key_hash(ev) & (OC_PROF_SLOTS - 1u), k;
	struct kof_emu_obs_group *g;

	for (k = 0; k < OC_PROF_PROBES; k++, i = (i + 1u) & (OC_PROF_SLOTS - 1u)) {
		if (!p->slot[i])
			break;
		g = &p->g[p->slot[i] - 1u];
		if (key_eq(g, ev)) {
			p->out.repeats++;
			return g;
		}
	}
	if (k == OC_PROF_PROBES || p->out.n_group >= KOF_EMU_PROF_GROUPS) {
		drop(p, ev->kind);
		return NULL;
	}
	if (p->out.n_group == p->cap_g) {
		const uint32_t nc = p->cap_g ? p->cap_g * 2u : OC_PROF_FIRST;
		const uint64_t add = (uint64_t)(nc - p->cap_g) * sizeof *p->g;
		struct kof_emu_obs_group *ng;

		if (oc_scan_room(sc) < add || !(ng = realloc(p->g, (size_t)nc * sizeof *ng))) {
			drop(p, ev->kind);
			return NULL;
		}
		scan_charge(sc, add);
		p->held += add;
		p->g = ng;
		p->cap_g = nc;
	}
	g = &p->g[p->out.n_group++];
	p->slot[i] = (uint16_t)p->out.n_group;
	group_init(g, ev);
	return g;
}

/* Keep a prefix, never a sliding window. Once an overwrite has been missed
 * there is no safe way to attribute later uses to an earlier producer. */
static struct kof_emu_trace *record(struct kof_scanner *sc, struct oc_emu_prof *p, const struct kgenome_emu_obs_ev *ev)
{
	struct kof_emu_trace *t;

	if (p->out.first_missing_seq)
		return NULL;
	if (p->out.n_trace == KOF_EMU_TRACE_MAX ||
	    (ev->kind == KOF_EMU_OBS_MEMORY && ev->subkind == KOF_EMU_OBS_MEM_WRITE && !ev->span))
		goto cut;
	if (p->out.n_trace == p->cap_trace) {
		const uint32_t nc = p->cap_trace ? 2u * p->cap_trace : OC_PROF_FIRST;
		const uint64_t add = (uint64_t)(nc - p->cap_trace) * sizeof *t;

		if (oc_scan_room(sc) < add || !(t = realloc(p->trace, (size_t)nc * sizeof *t)))
			goto cut;
		scan_charge(sc, add);
		p->held += add;
		p->trace = t;
		p->cap_trace = nc;
	}
	t = &p->trace[p->out.n_trace++];
	*t = (struct kof_emu_trace){ .seq = ev->seq, .pc = ev->pc, .va = ev->va, .span = ev->span,
		.buf = ev->buf, .len = ev->len, .kind = ev->kind, .subkind = ev->subkind,
		.call_id = ev->call_id ? ev->call_id : ev->in_call, .region = ev->region,
		.phase = ev->phase, .outcome = ev->outcome, .abi = ev->abi, .id = ev->id,
		.model = ev->model, .cap = ev->cap, .row = ev->row, .n_arg = ev->n_arg,
		.arg_count_known = ev->arg_count_known, .result = ev->ret };
	memcpy(t->arg, ev->arg, sizeof t->arg);
	return t;
cut:
	p->out.first_missing_seq = ev->seq;
	return NULL;
}

/* The observer (struct kgenome_emu_observer.fn): one record, folded. */
/*
 * SCAN POINTS (owner, 2026-12-15): the two products of a forced run that are precise enough to scan, measured on 99 samples
 * (/mnt/games/normtest/emudata/report.md): an executable image in a program allocation (Mirai UPX: 9 runs) and code run
 * outside the object's image (stack, allocation, memory nobody described: 23 of 98 runs). Strings passed to calls are a
 * pattern source only and have no point here. Each point is told once per region entered (the observer says an EXEC ENTER
 * when the region changes, a HANDOFF or LAYER when the dispatch is told one), with the region and where control came from.
 *
 * Points: during the run (this observer: an EXEC outside the image, a PROTECT that makes a header executable) and when the run is
 * released (oc_emu_rebuild: every written allocation run that begins with a header, at_release, whatever the case decided).
 * DUMMY: nothing is scanned yet. The observer runs inside the run and has no machine (sc->emu.live is set after it), so a
 * point can only be NOTED here; the bytes are taken from the run's memory when it is released (objctx_emu_gather.c,
 * oc_emu_rebuild), and the image goes to the PE/ELF pipeline as a child, the code to the walk/CFG with its real addresses
 * (no invented header). The header test during the run is the emulator's (KOF_EMU_X_IMAGE_HEAD over the adjacent mappings
 * holding pc, KOF_EMU_M_IMAGE_HEAD at a PROTECT); at release it is rb_alloc_image_runs', the one the DECRYPT capture uses.
 */
void oc_emu_scan_image(struct kof_scanner *sc, const struct oc_emu_scan_point *pt)
{
	(void)sc;
	KOF_TRACE("[emu-scan] image release=%u seq=%llu pc=%#llx src=%#llx region=%u va=%#llx span=%llu flags=%#x\n",
		  pt->at_release, (unsigned long long)pt->seq, (unsigned long long)pt->pc, (unsigned long long)pt->src, pt->region,
		  (unsigned long long)pt->va, (unsigned long long)pt->span, pt->flags);
}

void oc_emu_scan_code(struct kof_scanner *sc, const struct oc_emu_scan_point *pt)
{
	(void)sc;
	KOF_TRACE("[emu-scan] code seq=%llu pc=%#llx src=%#llx region=%u va=%#llx span=%llu flags=%#x sub=%u\n",
		  (unsigned long long)pt->seq, (unsigned long long)pt->pc, (unsigned long long)pt->src, pt->region,
		  (unsigned long long)pt->va, (unsigned long long)pt->span, pt->flags, pt->subkind);
}

/* Which point a record is. Outside the object's image: code entering adjacent program mappings that begin with a header is an
 * image, other code is code; a PROTECT to executable of a range with a header is an image. A fetch from a page that is not
 * there (pc 0, the return sentinel: the fault path) is no code and no point. */
/* KNOWN DEFECT EMU-OBS-CAPTURE-INIMAGE (2026-12-16, M) [sev M]: code the run rewrote INSIDE the image is no capture point (X_IMAGE returns below), and an
 * EXEC's va/span is the whole mapping, not the written range, so no point knows which bytes are the new layer. Trigger: shikata_ga_nai ELF: all 14 layer
 * entries (flags X_IMAGE|X_WRITTEN) give no point; the one point is jmp rsi into an empty mmap. Effect: the decoded layer is scannable only from the end
 * state. Reproducer: /mnt/games/normtest/bzpack/ev_probe /mnt/games/normtest/shikata/s.elf. Fix: a point at an EXEC with X_WRITTEN wherever it is,
 * carrying the written range from the store trace (see EMU-OBS-WRITE-ROW). */
static void oc_emu_scan_point(struct kof_scanner *sc, const struct kgenome_emu_obs_ev *ev)
{
	struct oc_emu_scan_point pt;
	const int img_prot = ev->kind == KGENOME_EMU_OBS_MEMORY && ev->subkind == KGENOME_EMU_OBS_MEM_PROTECT &&
			     (ev->flags & KGENOME_EMU_OBS_M_IMAGE_HEAD);

	if (!img_prot && (ev->kind != KGENOME_EMU_OBS_EXEC || (ev->flags & KGENOME_EMU_OBS_X_IMAGE) || !ev->prot))
		return;
	memset(&pt, 0, sizeof pt);
	pt.seq = ev->seq;
	pt.insn = ev->insn;
	pt.pc = ev->pc;
	pt.src = ev->src;
	pt.va = ev->va;
	pt.span = ev->span;
	pt.subkind = ev->subkind;
	pt.flags = ev->flags;
	pt.region = ev->region;
	if (img_prot || ((ev->flags & KGENOME_EMU_OBS_X_DYNAMIC) && (ev->flags & KGENOME_EMU_OBS_X_IMAGE_HEAD)))
		oc_emu_scan_image(sc, &pt);
	else
		oc_emu_scan_code(sc, &pt);
}

static void oc_emu_obs(void *user, const struct kgenome_emu_obs_ev *ev)
{
	struct kof_scanner *sc = user;
	struct oc_emu_prof *p = sc->emu.v2.prof;
	struct kof_emu_obs_group *g;
	struct kof_emu_trace *t;

	if (!p)
		return;
	const int row = oc_emu_row(ev);

	oc_emu_collect(p, ev);
	if (sc->emu_cb && row)
		publish(sc, p, ev);
	p->out.events_seen++;
	p->out.insn = ev->insn;                 /* the last record's: what a run closed without an end is said at */
	if (ev->kind == KGENOME_EMU_OBS_RUN_END) {
		p->out.ended = 1;
		p->out.stop = ev->stop;
		return;
	}
	t = record(sc, p, ev);
	oc_emu_scan_point(sc, ev);
	if (ev->kind == KOF_EMU_OBS_MEMORY && ev->subkind == KOF_EMU_OBS_MEM_WRITE && !ev->span) {
		drop(p, ev->kind);      /* the store trace's quota marker: said by the profile (dropped, overflow) */
		return;
	}
	if (ev->kind == KGENOME_EMU_OBS_CALL && ev->phase == KGENOME_EMU_OBS_ENTER) {
		p->out.calls_started++;
		return;
	}
	if (ev->kind == KGENOME_EMU_OBS_CALL) {
		p->out.calls_completed++;
		if (ev->model == KGENOME_EMU_OBS_STUB || ev->model == KGENOME_EMU_OBS_UNMODELLED)
			p->out.unmodelled++;
	}
	if (!row)
		return;
	g = group_of(sc, p, ev);
	if (!g)
		return;
	if (sc->emu_cb && !g->row)
		g->row = p->rows;       /* a group's first record is the line just delivered: never held by the fold, whose key holds every field of the group's */
	if (t)
		t->group = (uint32_t)(g - p->g) + 1u;
	group_update(g, p, ev);
}

/* Before a forced run: the profile and the observer the run is to report to (installed with the events). 0 when the
 * profile could not be had; the run goes on unobserved and the object says it was cut (oc_scan_limit). */
int oc_emu_obs_begin(struct kof_scanner *sc, struct kgenome_emu_events *ev)
{
	struct oc_emu_prof *p;

	if (oc_scan_room(sc) < sizeof *p || !(p = calloc(1, sizeof *p))) {
		OC_LIMIT(sc, "emulated run's behaviour profile not made");
		return 0;
	}
	scan_charge(sc, sizeof *p);
	p->held = sizeof *p;
	p->out.size = sizeof p->out;
	p->out.run = sc->obj.emu.n_prof + 1u;
	sc->emu.v2.prof = p;
	memset(&sc->emu.v2.observer, 0, sizeof sc->emu.v2.observer);
	sc->emu.v2.observer.size = sizeof sc->emu.v2.observer;
	sc->emu.v2.observer.fn = oc_emu_obs;
	sc->emu.v2.observer.user = sc;
	ev->track_stores = 1;
	ev->obs = &sc->emu.v2.observer;
	return 1;
}

/* The run is released: its profile closed, once, and moved to the object. */
void oc_emu_obs_end(struct kof_scanner *sc)
{
	struct oc_emu_prof *p = sc->emu.v2.prof;
	struct kof_emu_profile *np;
	uint32_t k;

	if (!p)
		return;
	rep_flush(sc, p);                       /* a run released without its end: the repeats still said */
	for (k = 0; k < OC_REP_MAX; k++) {
		free(p->rep.hist[k].pay);
		free(p->rep.pend[k].pay);
	}
	oc_scan_release(sc, p->rep_held);
	p->rep_held = 0;
	sc->emu.v2.prof = NULL;
	p->out.calls_incomplete = p->out.calls_started - p->out.calls_completed;
	p->out.emu_case = sc->emu.v2.state;
	for (k = 1; k < KOF_EMU_OBS_KINDS; k++)
		p->out.source[k] = !kgenome_emu_obs_supported(k) ? KOF_EMU_SRC_UNSUPPORTED
				 : p->out.dropped[k] ? KOF_EMU_SRC_LOST : KOF_EMU_SRC_ON;
	/* Format diagnostics only after the guest has stopped. No guest text,
	 * argument values or contents are passed to the debug stream. */
	if (KOF_TRACING) {
		for (k = 0; k < p->out.n_group && k < 256u; k++) {
			const struct kof_emu_obs_group *g = p->g + k;

			KOF_TRACE("[emu-observe] run=%u first=%llu kind=%u sub=%u cap=%u count=%u model=%u\n",
				p->out.run, (unsigned long long)g->first_seq, g->kind, g->subkind,
				(unsigned)g->cap, g->count, g->model);
		}
		KOF_TRACE("[emu-observe] run=%u ended=%u groups=%u omitted=%u first-gap=%llu\n", p->out.run,
			(unsigned)p->out.ended, p->out.n_group, p->out.n_group - k, (unsigned long long)p->out.first_missing_seq);
	}
	p->out.group = p->g;
	p->out.trace = p->trace;
	p->out.bytes = p->held - sizeof *p;
	if (oc_scan_room(sc) < sizeof *np ||
	    !(np = realloc(sc->obj.emu.prof, ((size_t)sc->obj.emu.n_prof + 1u) * sizeof *np))) {
		OC_LIMIT(sc, "emulated run's behaviour profile not kept");
		free(p->g);
		free(p->trace);
		oc_scan_release(sc, p->held);
		free(p);
		return;
	}
	scan_charge(sc, sizeof *np);
	sc->obj.emu.prof = np;
	np[sc->obj.emu.n_prof++] = p->out;
	sc->obj.emu.prof_held += sizeof *np + p->out.bytes;
	oc_scan_release(sc, sizeof *p);         /* the groups stay charged, now the object's */
	free(p);
}

/* The object's profiles let go (sx_obj_begin, the scanner's end). */
void oc_emu_obs_drop(struct kof_scanner *sc)
{
	uint32_t i;

	for (i = 0; i < sc->obj.emu.n_prof; i++) {
		free((void *)(uintptr_t)sc->obj.emu.prof[i].trace);
		free((void *)(uintptr_t)sc->obj.emu.prof[i].group);       /* the profile's own, lent const to the host */
	}
	free(sc->obj.emu.prof);
	sc->obj.emu.prof = NULL;
	sc->obj.emu.n_prof = 0;
	oc_scan_release(sc, sc->obj.emu.prof_held);
	sc->obj.emu.prof_held = 0;
}
