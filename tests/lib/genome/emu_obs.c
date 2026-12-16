/*
 * emu_obs.c - THE READ-ONLY OBSERVER OF A RUN (phenotype/emu_obs.h), against the lib alone.
 *
 * What is checked: every call is one ENTER and one LEAVE with the same call_id and nothing between them that is not
 * the call's own; seq counts every record in order; the interface, the name, the arguments, nucleo's word and the
 * model are what the dispatch did (a modelled API, a listed export with a fixed answer, a stub, a Linux call answered,
 * one refused, one that ends the run, a Windows guest's direct syscall); a forced run's event is observed BEFORE the
 * event callback answers, so the event a callback stops the run at is in the record; the end of a run is said with
 * and without events; an observer of the wrong size is refused; and a run observed and a run not observed end in the
 * same state.
 *
 * SIMULATED bytes only: code written here.
 */
#include <kgenome.h>
#include <phenotype/emu.h>
#include <phenotype/emu_run_private.h>   /* struct kgenome_emu (win_k32_base), kgenome_emu_lay_run_end */
#include <celllysis/nucleo.h>
#include "hk.h"

#define CODE  0x400000ull
#define DATA  0x600000ull
#define STACK 0x7ff00000ull

#define LOGN 128
struct rec {
	char who;                               /* 'o' observer, 'e' event callback */
	struct kgenome_emu_obs_ev ev;           /* ev.text points at `text` below: the record's own is valid in the callback only */
	uint32_t ev_kind;
	char text[48];
	uint8_t via[16];                        /* ev.via_code points here: the record's own is valid in the callback only */
};
struct log {
	struct rec r[LOGN];
	unsigned n, over;
	uint32_t answer_layer;                  /* what the event callback answers a LAYER */
};

static void obs_fn(void *user, const struct kgenome_emu_obs_ev *ev)
{
	struct log *L = user;

	if (L->n >= LOGN) {
		L->over++;
		return;
	}
	L->r[L->n].who = 'o';
	L->r[L->n].ev = *ev;
	if (ev->text) {
		snprintf(L->r[L->n].text, sizeof L->r[L->n].text, "%s", ev->text);
		L->r[L->n].ev.text = L->r[L->n].text;
	}
	if (ev->via_code && ev->via_len <= sizeof L->r[L->n].via) {
		memcpy(L->r[L->n].via, ev->via_code, ev->via_len);
		L->r[L->n].ev.via_code = L->r[L->n].via;
	}
	L->n++;
}

static uint32_t ev_fn(void *user, struct kgenome_emu *e, const struct kgenome_emu_event_info *ev)
{
	struct log *L = user;

	(void)e;
	if (L->n < LOGN) {
		L->r[L->n].who = 'e';
		L->r[L->n].ev_kind = ev->kind;
		L->n++;
	}
	return ev->kind == KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION ? L->answer_layer : KGENOME_EMU_ACT_CONTINUE;
}

static struct kgenome_emu *mk(unsigned bits, const uint8_t *code, unsigned n, unsigned code_perm)
{
	struct kgenome_emu_cfg cfg;
	struct kgenome_emu *e;

	memset(&cfg, 0, sizeof cfg);
	cfg.bits = bits;
	cfg.max_insn = 100000;
	e = kgenome_emu_new(&cfg);
	if (!e)
		return NULL;
	kgenome_emu_map(e, CODE, code, n, 0x1000, code_perm);
	kgenome_emu_map(e, DATA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_map(e, STACK, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK + 0x8000u);
	kgenome_emu_set_rip(e, CODE);
	return e;
}

static void observe(struct kgenome_emu *e, struct log *L)
{
	struct kgenome_emu_observer o;

	memset(&o, 0, sizeof o);
	o.size = sizeof o;
	o.fn = obs_fn;
	o.user = L;
	kgenome_emu_set_observer(e, &o);
}

/* The calls of the record, checked as pairs: ENTER then its LEAVE, same id, ids 1.., seq 1.. with no gap. */
static unsigned pairs(const struct log *L, const struct kgenome_emu_obs_ev **leave, unsigned max)
{
	unsigned i, n = 0;
	uint64_t seq = 0;

	for (i = 0; i < L->n; i++) {
		if (L->r[i].who != 'o')
			continue;
		CK(L->r[i].ev.seq == ++seq);
		CK(L->r[i].ev.size == sizeof(struct kgenome_emu_obs_ev));
		if (L->r[i].ev.kind != KGENOME_EMU_OBS_CALL)
			continue;
		if (L->r[i].ev.phase == KGENOME_EMU_OBS_ENTER) {
			CK(i + 1 < L->n && L->r[i + 1].who == 'o' && L->r[i + 1].ev.kind == KGENOME_EMU_OBS_CALL &&
			   L->r[i + 1].ev.phase == KGENOME_EMU_OBS_LEAVE && L->r[i + 1].ev.call_id == L->r[i].ev.call_id);
			CK(L->r[i].ev.call_id == n + 1);
			if (i + 1 < L->n && n < max)
				leave[n] = &L->r[i + 1].ev;
			n++;
		}
	}
	return n;
}

/* 1. Linux: a call answered, one refused, one that ends the run. */
static void linux_calls(void)
{
	static const uint8_t code[] = {
		0xb8, 0x01, 0, 0, 0,            /* 0x00 mov eax, 1 (write)        */
		0xbf, 0x01, 0, 0, 0,            /* 0x05 mov edi, 1                */
		0xbe, 0x00, 0, 0x60, 0,         /* 0x0a mov esi, DATA             */
		0xba, 0x03, 0, 0, 0,            /* 0x0f mov edx, 3                */
		0x0f, 0x05,                     /* 0x14 syscall                   */
		0xb8, 0xe7, 0x03, 0, 0,         /* 0x16 mov eax, 999 (no such)    */
		0x0f, 0x05,                     /* 0x1b syscall                   */
		0xb8, 0xe7, 0, 0, 0,            /* 0x1d mov eax, 231 (exit_group) */
		0x31, 0xff,                     /* 0x22 xor edi, edi              */
		0x0f, 0x05,                     /* 0x24 syscall                   */
		0xf4
	};
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[4] = { 0 };
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X), *b;
	enum kgenome_emu_stop st, st_b;
	uint8_t fl = 0;

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	observe(e, &L);
	st = kgenome_emu_run(e);
	CK(st == KGENOME_EMU_STOP_EXIT);
	CK(pairs(&L, lv, 4) == 3 && L.n == 7 && !L.over);
	/* the run's first fetch: control is in a region, and nothing branched there */
	CK(L.r[0].ev.kind == KGENOME_EMU_OBS_EXEC && L.r[0].ev.subkind == KGENOME_EMU_OBS_EXEC_ENTER && L.r[0].ev.pc == CODE &&
	   L.r[0].ev.src == 0 && (L.r[0].ev.flags & KGENOME_EMU_OBS_X_WHERE) == KGENOME_EMU_OBS_X_OTHER &&
	   !(L.r[0].ev.flags & KGENOME_EMU_OBS_X_BYTES_KNOWN));
	if (lv[0] && lv[1] && lv[2]) {
		CK(lv[0]->abi == KGENOME_EMU_OBS_ABI_LINUX && lv[0]->id == 1 && lv[0]->bits == 64);
		CK(lv[0]->name && !strcmp(lv[0]->name, "write"));
		CK(lv[0]->pc == CODE + 0x14 && lv[0]->arg[0] == 1 && lv[0]->arg[1] == DATA && lv[0]->arg[2] == 3);
		CK(lv[0]->n_arg == 6 && !lv[0]->arg_count_known);   /* six registers: a syscall's arity is not known */
		CK(lv[0]->cap == kgenome_nucleo_cap_of_syscall(64, 1, lv[0]->arg, &fl) && lv[0]->cap != 0);
		CK(lv[0]->model == KGENOME_EMU_OBS_MODELLED && lv[0]->ret == 3 && lv[0]->outcome == KGENOME_EMU_OBS_SUCCESS);
		CK(!lv[0]->stopped);
		CK(lv[1]->id == 999 && lv[1]->model == KGENOME_EMU_OBS_UNMODELLED);
		CK(lv[1]->ret == (uint64_t)-38 && lv[1]->outcome == KGENOME_EMU_OBS_FAILED);
		CK(lv[2]->id == 231 && lv[2]->stopped && lv[2]->stop == KGENOME_EMU_STOP_EXIT);
		CK(lv[2]->outcome == KGENOME_EMU_OBS_NO_RETURN);
	}
	/* the run end with no events is said once */
	kgenome_emu_lay_run_end(e, st);
	CK(L.n == 8 && L.r[7].ev.kind == KGENOME_EMU_OBS_RUN_END && L.r[7].ev.stopped && L.r[7].ev.stop == KGENOME_EMU_STOP_EXIT);
	CK(L.r[7].ev.seq == 8);

	/* observed and not observed end in the same state */
	b = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(b != NULL);
	if (b) {
		st_b = kgenome_emu_run(b);
		CK(st_b == st && kgenome_emu_get_rip(b) == kgenome_emu_get_rip(e));
		CK(kgenome_emu_get_reg(b, KGENOME_EMU_RAX) == kgenome_emu_get_reg(e, KGENOME_EMU_RAX));
		CK(kgenome_emu_insn_count(b) == kgenome_emu_insn_count(e));
		kgenome_emu_free(b);
	}
	kgenome_emu_free(e);
}

/* 2. An observer of the wrong size is refused; NULL turns one off; setting again restarts the counters. */
static void refusals(void)
{
	static const uint8_t code[] = { 0xb8, 0xe7, 0x03, 0, 0, 0x0f, 0x05, 0xf4 };
	static struct log L;
	struct kgenome_emu_observer o;
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	memset(&o, 0, sizeof o);
	o.size = sizeof o - 1u;
	o.fn = obs_fn;
	o.user = &L;
	kgenome_emu_set_observer(e, &o);
	(void)kgenome_emu_run(e);
	CK(L.n == 0);
	kgenome_emu_set_observer(NULL, &o);     /* not a crash */
	kgenome_emu_free(e);

	e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	if (!e)
		return;
	observe(e, &L);
	kgenome_emu_set_observer(e, NULL);
	(void)kgenome_emu_run(e);
	CK(L.n == 0);
	kgenome_emu_free(e);

	CK(kgenome_emu_obs_supported(KGENOME_EMU_OBS_CALL) && kgenome_emu_obs_supported(KGENOME_EMU_OBS_EXEC) &&
	   kgenome_emu_obs_supported(KGENOME_EMU_OBS_IO) && kgenome_emu_obs_supported(KGENOME_EMU_OBS_RUN_END));
	CK(kgenome_emu_obs_supported(KGENOME_EMU_OBS_MEMORY) && kgenome_emu_obs_supported(KGENOME_EMU_OBS_SEGMENT) &&
	   kgenome_emu_obs_supported(KGENOME_EMU_OBS_EXCEPTION) && kgenome_emu_obs_supported(KGENOME_EMU_OBS_IMAGE));
	CK(!kgenome_emu_obs_supported(0) && !kgenome_emu_obs_supported(KGENOME_EMU_OBS_KINDS));
}

static unsigned api_id(const char *name)
{
	unsigned i;

	for (i = 0; i < kgenome_emu_win_api_count(); i++)
		if (!strcmp(kgenome_emu_win_api_name(i), name))
			return i;
	return ~0u;
}

static unsigned export_flat(const char *name)
{
	unsigned i;

	for (i = 0; i < kgenome_emu_win_export_total(); i++) {
		const struct kgenome_emu_win_name *w = kgenome_emu_win_export_at(i, NULL);

		if (w && !strcmp(w->name, name))
			return i;
	}
	return ~0u;
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

/* 3. Windows: a modelled API, a listed export with a fixed answer, a stub; then a direct syscall. */
static void windows_calls(void)
{
	uint8_t code[] = {
		0xb8, 0, 0, 0, 0, 0x0f, 0x05,   /* 0x00 GetTickCount            */
		0xb8, 0, 0, 0, 0, 0x0f, 0x05,   /* 0x07 IsWow64Process          */
		0xb8, 0, 0, 0, 0, 0x0f, 0x05,   /* 0x0e strrchr (no model)       */
		0xf4
	};
	static const uint8_t nt[] = { 0xb8, 0x3b, 0, 0, 0, 0x0f, 0x05, 0xf4 };
	const unsigned tick = api_id("GetTickCount"), wow = export_flat("IsWow64Process"), sl = export_flat("strrchr");
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[4] = { 0 };
	struct kgenome_emu *e;

	CK(tick != ~0u && wow != ~0u && sl != ~0u);
	if (tick == ~0u || wow == ~0u || sl == ~0u)
		return;
	put32(code + 1, kgenome_emu_win_api_trap(tick));
	put32(code + 8, kgenome_emu_win_export_trap(wow));
	put32(code + 15, kgenome_emu_win_export_trap(sl));
	e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	kgenome_emu_set_reg(e, KGENOME_EMU_RCX, ~(uint64_t)0);  /* IsWow64Process(GetCurrentProcess(), DATA) */
	kgenome_emu_set_reg(e, KGENOME_EMU_RDX, DATA);
	observe(e, &L);
	(void)kgenome_emu_run(e);
	CK(pairs(&L, lv, 4) == 3);
	if (lv[0] && lv[1] && lv[2]) {
		CK(lv[0]->abi == KGENOME_EMU_OBS_ABI_WINAPI && lv[0]->id == tick && lv[0]->name && !strcmp(lv[0]->name, "GetTickCount"));
		CK(lv[0]->module != NULL && lv[0]->target == CODE + 5);
		CK(lv[0]->model == KGENOME_EMU_OBS_MODELLED && lv[0]->n_arg == 0 && lv[0]->arg_count_known);
		CK(lv[1]->abi == KGENOME_EMU_OBS_ABI_WINEXPORT && lv[1]->id == wow && lv[1]->model == KGENOME_EMU_OBS_PARTIAL);
		CK(lv[1]->n_arg == 2 && lv[1]->arg[1] == DATA && lv[1]->arg_count_known);
		CK(lv[2]->abi == KGENOME_EMU_OBS_ABI_WINEXPORT && lv[2]->name && !strcmp(lv[2]->name, "strrchr"));
		CK(lv[2]->model == KGENOME_EMU_OBS_STUB && lv[2]->outcome == KGENOME_EMU_OBS_UNKNOWN);
		CK(lv[2]->n_arg == 4 && !lv[2]->arg_count_known);       /* the count nobody knows: four read, said so */
	}
	kgenome_emu_free(e);

	e = mk(64, nt, sizeof nt, KGENOME_EMU_R | KGENOME_EMU_X);
	if (!e)
		return;
	e->win_k32_base = 0x7ff800000000ull;     /* a Windows guest */
	memset(&L, 0, sizeof L);
	observe(e, &L);
	(void)kgenome_emu_run(e);
	CK(pairs(&L, lv, 4) == 1 && L.n == 3);
	if (lv[0]) {
		CK(lv[0]->abi == KGENOME_EMU_OBS_ABI_NT_DIRECT && lv[0]->id == 0x3b && lv[0]->pc == CODE + 5);
		CK(lv[0]->model == KGENOME_EMU_OBS_UNMODELLED && lv[0]->ret == 0xc000001cu &&
		   lv[0]->outcome == KGENOME_EMU_OBS_FAILED);
	}
	kgenome_emu_free(e);
}

/* 4. A forced run's layer: observed before the callback answers, also when the answer stops the run there. */
static void layer(uint32_t answer)
{
	static const uint8_t code[] = {
		0xc6, 0x05, 0x01, 0, 0, 0, 0x90, /* 0x00 mov byte [rip+1], 0x90 (writes 0x08) */
		0x90,                            /* 0x07 nop                                   */
		0xf4,                            /* 0x08 hlt -> nop: a written byte runs        */
		0xf4                             /* 0x09 hlt                                    */
	};
	static const struct kgenome_emu_rng lay = { CODE, CODE + 0x1000u };
	static struct log L;
	struct kgenome_emu_observer o;
	struct kgenome_emu_events ev;
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	enum kgenome_emu_stop st;
	unsigned i, obs_at = ~0u, ev_at = ~0u;

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	L.answer_layer = answer;
	memset(&o, 0, sizeof o);
	o.size = sizeof o;
	o.fn = obs_fn;
	o.user = &L;
	memset(&ev, 0, sizeof ev);
	ev.fn = ev_fn;
	ev.user = &L;
	ev.layout = &lay;
	ev.n_layout = 1;
	ev.obs = &o;                            /* installed with the events */
	kgenome_emu_set_events(e, &ev);
	st = kgenome_emu_run(e);
	kgenome_emu_lay_run_end(e, st);
	for (i = 0; i < L.n; i++) {
		if (L.r[i].who == 'o' && L.r[i].ev.kind == KGENOME_EMU_OBS_EXEC &&
		    L.r[i].ev.subkind == KGENOME_EMU_OBS_EXEC_LAYER && obs_at == ~0u)
			obs_at = i;
		if (L.r[i].who == 'e' && L.r[i].ev_kind == KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION && ev_at == ~0u)
			ev_at = i;
	}
	CK(obs_at != ~0u && ev_at != ~0u && obs_at < ev_at);
	if (obs_at != ~0u) {
		CK(L.r[obs_at].ev.subkind == KGENOME_EMU_OBS_EXEC_LAYER && L.r[obs_at].ev.pc == CODE + 8);
		CK(L.r[obs_at].ev.src == CODE && L.r[obs_at].ev.from_label == 1 && L.r[obs_at].ev.to_label == 1);
		/* in the object's layout, written by the run, never run before it was written: new code, not self-modified */
		CK(L.r[obs_at].ev.flags == (KGENOME_EMU_OBS_X_IMAGE | KGENOME_EMU_OBS_X_WRITTEN | KGENOME_EMU_OBS_X_WRITTEN_PAGE |
					    KGENOME_EMU_OBS_X_BYTES_KNOWN));
		CK(L.r[obs_at].ev.region == 1 && L.r[obs_at].ev.va == CODE && L.r[obs_at].ev.span == 0x1000u);
	}
	CK(L.n >= 2 && L.r[L.n - 2].who == 'o' && L.r[L.n - 2].ev.kind == KGENOME_EMU_OBS_RUN_END && L.r[L.n - 2].ev.stopped);
	CK(L.r[L.n - 1].who == 'e' && L.r[L.n - 1].ev_kind == KGENOME_EMU_EV_RUN_END);
	if (answer == KGENOME_EMU_ACT_CAPTURE_STOP)
		CK(st == KGENOME_EMU_STOP_HANDOFF && kgenome_emu_get_rip(e) == CODE + 8);
	else
		CK(kgenome_emu_get_rip(e) == CODE + 9);
	kgenome_emu_free(e);
}

/* The next observer record of `kind` (and `sub`, 0 any) at or after *at; NULL when none. */
static const struct kgenome_emu_obs_ev *next_of(const struct log *L, unsigned *at, uint32_t kind, uint32_t sub)
{
	for (; *at < L->n; (*at)++)
		if (L->r[*at].who == 'o' && L->r[*at].ev.kind == kind && (!sub || L->r[*at].ev.subkind == sub))
			return &L->r[(*at)++].ev;
	return NULL;
}

/* 5. WHERE CODE RUNS (no forced run: no byte marks): a mapping the run made, the same address mapped again (another
 *    region), the stack made executable; and the mapping records said with the call that made them. */
static void exec_regions(void)
{
	static const uint8_t code[] = {
		0xb8, 0x09, 0x00, 0x00, 0x00, 0x31, 0xff, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00, 0x41, 0xba, 0x22,
		0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05,       /* mmap(0, 4K, RWX)   */
		0x48, 0x89, 0xc3, 0xc6, 0x03, 0xc3,                                                             /* rbx; [rbx] = ret   */
		0xff, 0xd3,                                                                                     /* 0x29 call rbx      */
		0xb8, 0x0b, 0x00, 0x00, 0x00, 0x48, 0x89, 0xdf, 0xbe, 0x00, 0x10, 0x00, 0x00, 0x0f, 0x05,       /* munmap(rbx, 4K)    */
		0xb8, 0x09, 0x00, 0x00, 0x00, 0x48, 0x89, 0xdf, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00, 0x41, 0xba,
		0x32, 0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05, /* mmap(rbx, FIXED)   */
		0xc6, 0x03, 0xc3, 0xff, 0xd3,                                                                   /* 0x61 call rbx      */
		0xb8, 0x0a, 0x00, 0x00, 0x00, 0x48, 0x89, 0xdf, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x05, 0x00, 0x00, 0x00, 0x0f, 0x05,
		/* mprotect(rbx, 4K, RX) */
		0xb8, 0x0a, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x00, 0xf0, 0x7f, 0xbe, 0x00, 0x00, 0x01, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00,
		0x0f, 0x05,                                                                                     /* mprotect(STACK, RWX) */
		0x6a, 0xc3, 0xff, 0xd4,                                                                         /* push ret; 0x8f call rsp */
		0x58, 0xf4
	};
	static struct log L;
	const struct kgenome_emu_obs_ev *a1, *a2, *x1, *x2, *b1, *f1, *p1, *p2, *xs, *bs;
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	unsigned at = 0;
	uint64_t buf;

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	kgenome_emu_set_stack_range(e, STACK, STACK + 0x10000u);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	CK(!L.over);
	a1 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_ALLOC);
	x1 = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	b1 = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	f1 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_FREE);
	a2 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_ALLOC);
	x2 = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	(void)next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	p1 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_PROTECT);
	p2 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_PROTECT);
	xs = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	bs = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	CK(a1 && x1 && b1 && f1 && a2 && x2 && p1 && p2 && xs && bs);
	if (!(a1 && x1 && b1 && f1 && a2 && x2 && p1 && p2 && xs && bs)) {
		kgenome_emu_free(e);
		return;
	}
	buf = a1->va;
	/* the allocation is the mmap's: inside call 1, at its call site, the record it made */
	CK(a1->in_call == 1 && a1->pc == CODE + 0x21 && a1->span == 0x1000u && a1->prot == 7u && a1->region == 1 && !a1->flags);
	CK(a1->abi == KGENOME_EMU_OBS_ABI_LINUX && a1->id == 9 && a1->name && !strcmp(a1->name, "mmap"));
	/* the call into it: DYNAMIC, region 1, written by the guest (the page: no byte marks here), from the call */
	CK(x1->pc == buf && x1->src == CODE + 0x29 && x1->region == 1 && x1->va == buf && x1->span == 0x1000u && x1->in_call == 0);
	CK(x1->flags == (KGENOME_EMU_OBS_X_DYNAMIC | KGENOME_EMU_OBS_X_WRITTEN_PAGE));
	/* the branch that brought it there, as the run decoded and executed it: `call rbx` (ff d3) at the call site */
	CK(x1->via_at == CODE + 0x29 && x1->via_len == 2 && x1->via_mode == 64 && x1->via_code &&
	   x1->via_code[0] == 0xff && x1->via_code[1] == 0xd3);
	/* back from it: the region the run began in, the ret its source */
	CK(b1->pc == CODE + 0x2b && b1->src == buf && (b1->flags & KGENOME_EMU_OBS_X_WHERE) == KGENOME_EMU_OBS_X_OTHER);
	/* the ret the guest wrote into the buffer (c3), where it ran */
	CK(b1->via_at == buf && b1->via_len == 1 && b1->via_code && b1->via_code[0] == 0xc3);
	/* the first fetch of a run has no branch before it */
	CK(L.r[0].ev.via_len == 0);
	CK(f1->va == buf && f1->span == 0x1000u && f1->in_call == 2);
	/* the same address again is ANOTHER region: two generations are never one */
	CK(a2->va == buf && a2->region == 2 && a2->in_call == 3);
	CK(x2->pc == buf && x2->region == 2 && x2->src == CODE + 0x61 && (x2->flags & KGENOME_EMU_OBS_X_DYNAMIC));
	/* RX over a page the guest wrote: no longer writable, was executable already */
	CK(p1->va == buf && p1->prot == 5u && p1->flags == KGENOME_EMU_OBS_M_WRITTEN_BEFORE && p1->in_call == 4);
	/* the stack made executable (it was not), over the return addresses the calls pushed */
	CK(p2->va == STACK && p2->span == 0x10000u && p2->prot == 7u &&
	   p2->flags == (KGENOME_EMU_OBS_M_EXEC_NOW | KGENOME_EMU_OBS_M_WRITTEN_BEFORE));
	/* code on the stack, entered by `call rsp` */
	CK(xs->src == CODE + 0x8f && (xs->flags & KGENOME_EMU_OBS_X_WHERE) == KGENOME_EMU_OBS_X_STACK &&
	   (xs->flags & KGENOME_EMU_OBS_X_WRITTEN_PAGE) && xs->va == STACK && xs->span == 0x10000u && !xs->region);
	CK(bs->pc == CODE + 0x91 && (bs->flags & KGENOME_EMU_OBS_X_WHERE) == KGENOME_EMU_OBS_X_OTHER);
	/* THE WORD OF AN EXECUTION (owner, 2026-12-16; obs_exec_cap): entering memory the run made - the mapping, both generations,
	 * the stack - is exec-memory; coming back to the code the run began in is no word (a fact of the trace, not a row) */
	CK(x1->cap == KGENOME_NUCLEO_EXEC_REG && x2->cap == KGENOME_NUCLEO_EXEC_REG && xs->cap == KGENOME_NUCLEO_EXEC_REG);
	CK(b1->cap == KGENOME_NUCLEO_NONE && bs->cap == KGENOME_NUCLEO_NONE && L.r[0].ev.cap == KGENOME_NUCLEO_NONE);
	kgenome_emu_free(e);
}

/* 5b. A PROTECT IS NOT ANOTHER ALLOCATION: a running buffer made RX is the region it was. A reservation never touched made
 *     executable is said from the record (1 MiB, more than the run has pages: the snapshot test reads none of it, so no
 *     page exists yet). A mapping over the page that runs changes the region of
 *     the next instruction, with nothing branching there. */
static void protect_and_remap(void)
{
	static const uint8_t code[] = {
		0xb8, 0x09, 0x00, 0x00, 0x00, 0x31, 0xff, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00, 0x41, 0xba, 0x22,
		0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05, 0x48, 0x89, 0xc3, 0xc6, 0x03,
		0xc3, 0xff, 0xd3, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0x48, 0x89, 0xdf, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x05, 0x00, 0x00,
		0x00, 0x0f, 0x05, 0xff, 0xd3, 0xb8, 0x09, 0x00, 0x00, 0x00, 0x31, 0xff, 0xbe, 0x00, 0x00, 0x10, 0x00, 0xba, 0x03, 0x00,
		0x00, 0x00, 0x41, 0xba, 0x22, 0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05,
		0x48, 0x89, 0xc7, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x00, 0x10, 0x00, 0xba, 0x05, 0x00, 0x00, 0x00, 0x0f, 0x05,
		0xb8, 0x09, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x00, 0x40, 0x00, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x05, 0x00, 0x00, 0x00,
		0x41, 0xba, 0x32, 0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05, 0x90, 0xf4
	};
	static struct log L;
	const struct kgenome_emu_obs_ev *x1, *x2, *pr, *xr;
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	unsigned at = 0;

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	(void)next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);   /* the run's start */
	x1 = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	(void)next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	x2 = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	(void)next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	at = 0;
	(void)next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_PROTECT);
	pr = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_PROTECT);
	xr = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	CK(x1 && x2 && pr && xr);
	if (x1 && x2 && pr && xr) {
		CK(x1->src == CODE + 0x29 && x1->region == 1 && (x1->flags & KGENOME_EMU_OBS_X_DYNAMIC));
		CK(x2->src == CODE + 0x3f && x2->region == 1 && x2->pc == x1->pc && x2->prot == 5u);
		CK(pr->prot == 5u && pr->span == 0x100000u && pr->flags == KGENOME_EMU_OBS_M_EXEC_NOW);
		CK(xr->pc == CODE + 0x9e && xr->src == 0 && (xr->flags & KGENOME_EMU_OBS_X_DYNAMIC) && xr->region == 5);   /* records 2 and 4 were the protects */
	}
	kgenome_emu_free(e);
}

/* 6. SELF-MODIFIED CODE (a forced run: byte marks): two bytes run, are written, run again. The first is the layer event's
 *    and carries the flag; the second, same writer's candidate, has no event of its own and is REWRITTEN. */
static void self_modified(void)
{
	static const uint8_t code[] = {
		0xb9, 0x02, 0x00, 0x00, 0x00,                   /* 0x00 mov ecx, 2                   */
		0x90, 0x90,                                     /* 0x05 T1, 0x06 T2                  */
		0xc6, 0x05, 0xf7, 0xff, 0xff, 0xff, 0x90,       /* 0x07 mov byte [rip-9], 0x90 (T1)  */
		0xc6, 0x05, 0xf1, 0xff, 0xff, 0xff, 0x90,       /* 0x0e mov byte [rip-15], 0x90 (T2) */
		0xff, 0xc9, 0x75, 0xec,                         /* 0x15 dec ecx; jnz T1              */
		0xf4
	};
	static const struct kgenome_emu_rng lay = { CODE, CODE + 0x1000u };
	static struct log L;
	struct kgenome_emu_observer o;
	struct kgenome_emu_events ev;
	const struct kgenome_emu_obs_ev *en, *ly, *rw;
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	unsigned at = 0, n_rw = 0, i;

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	memset(&o, 0, sizeof o);
	o.size = sizeof o;
	o.fn = obs_fn;
	o.user = &L;
	memset(&ev, 0, sizeof ev);
	ev.layout = &lay;
	ev.n_layout = 1;
	ev.obs = &o;
	kgenome_emu_set_events(e, &ev);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	en = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	ly = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_LAYER);
	rw = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_REWRITTEN);
	CK(en && ly && rw);
	if (en)
		CK(en->pc == CODE && en->flags == (KGENOME_EMU_OBS_X_IMAGE | KGENOME_EMU_OBS_X_BYTES_KNOWN) && en->region == 1);
	if (ly) {
		CK(ly->pc == CODE + 5 && ly->src == CODE + 0x0e);
		CK(ly->flags == (KGENOME_EMU_OBS_X_IMAGE | KGENOME_EMU_OBS_X_WRITTEN | KGENOME_EMU_OBS_X_WRITTEN_PAGE |
				 KGENOME_EMU_OBS_X_SELF_MODIFIED | KGENOME_EMU_OBS_X_BYTES_KNOWN));
	}
	if (rw) {
		CK(rw->pc == CODE + 6 && rw->src == CODE + 0x0e && rw->from_written);
		CK(rw->flags & KGENOME_EMU_OBS_X_SELF_MODIFIED);
	}
	for (i = 0; i < L.n; i++)
		n_rw += L.r[i].ev.kind == KGENOME_EMU_OBS_EXEC && L.r[i].ev.subkind == KGENOME_EMU_OBS_EXEC_REWRITTEN;
	CK(n_rw == 1);                          /* the first pass ran bytes nobody had written: no self-modification */
	kgenome_emu_free(e);
}

/* 7. SEGMENTS: FS given a base by arch_prctl, two accesses through it (a read-modify-write said once), CS read. */
static void segments(void)
{
	static const uint8_t code[] = {
		0xb8, 0x9e, 0x00, 0x00, 0x00, 0xbf, 0x02, 0x10, 0x00, 0x00, 0xbe, 0x00, 0x00, 0x60, 0x00, 0x0f, 0x05,
		0x64, 0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00,           /* 0x11 mov rax, fs:[0x10]   */
		0x64, 0x48, 0x83, 0x04, 0x25, 0x18, 0x00, 0x00, 0x00, 0x01,     /* 0x1a add qword fs:[0x18], 1 */
		0x66, 0x8c, 0xc8,                                               /* 0x24 mov ax, cs           */
		0xf4
	};
	static struct log L;
	const struct kgenome_emu_obs_ev *b, *r1, *r2, *sl;
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	unsigned at = 0, i, n_seg = 0;

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	b = next_of(&L, &at, KGENOME_EMU_OBS_SEGMENT, KGENOME_EMU_OBS_SEG_BASE);
	r1 = next_of(&L, &at, KGENOME_EMU_OBS_SEGMENT, KGENOME_EMU_OBS_SEG_ACCESS);
	r2 = next_of(&L, &at, KGENOME_EMU_OBS_SEGMENT, KGENOME_EMU_OBS_SEG_ACCESS);
	sl = next_of(&L, &at, KGENOME_EMU_OBS_SEGMENT, KGENOME_EMU_OBS_SEG_SELECTOR);
	CK(b && r1 && r2 && sl);
	if (b && r1 && r2 && sl) {
		CK(b->code == 4 && b->va == DATA && b->in_call == 1 && b->pc == CODE + 0x0f);
		CK(r1->code == 4 && r1->va == 0x10 && r1->pc == CODE + 0x11 && !r1->in_call);
		CK(r2->code == 4 && r2->va == 0x18 && r2->pc == CODE + 0x1a);
		CK(sl->code == 1 && sl->va == 0x33 && sl->pc == CODE + 0x24);
	}
	for (i = 0; i < L.n; i++)
		n_seg += L.r[i].ev.kind == KGENOME_EMU_OBS_SEGMENT;
	CK(n_seg == 4);
	kgenome_emu_free(e);
}

/* 8. EXCEPTIONS, Linux: a SIGSEGV handler moves rip past the fault and returns through rt_sigreturn; with no handler the
 *    run ends at the fault. */
static void linux_exceptions(void)
{
	static const uint8_t code[] = {
		0xb8, 0x0d, 0x00, 0x00, 0x00, 0xbf, 0x0b, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x01, 0x60, 0x00, 0x31, 0xd2, 0x41, 0xba, 0x08,
		0x00, 0x00, 0x00, 0x0f, 0x05,                                   /* rt_sigaction(SIGSEGV, DATA+0x100) */
		0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00,                 /* 0x19 mov rax, [0x10]: the fault    */
		0x31, 0xff, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xf4      /* 0x21 exit(0)                       */
	};
	static const uint8_t hnd[] = {
		0x48, 0xc7, 0x82, 0xa8, 0x00, 0x00, 0x00, 0x21, 0x00, 0x40, 0x00, 0xc3,   /* 0x80 uc.rip = CODE+0x21; ret */
		0x00, 0x00, 0x00, 0x00,
		0xb8, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05                                  /* 0x90 rt_sigreturn             */
	};
	static const uint8_t bare[] = { 0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, 0xf4 };
	static struct log L;
	uint8_t img[0xa0];
	const uint64_t act[4] = { CODE + 0x80, 0x04000000u, CODE + 0x90, 0 };
	const struct kgenome_emu_obs_ev *ra, *hd, *rs, *fe;
	struct kgenome_emu *e;
	unsigned at = 0;

	memset(img, 0, sizeof img);
	memcpy(img, code, sizeof code);
	memcpy(img + 0x80, hnd, sizeof hnd);
	e = mk(64, img, sizeof img, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_mem_wr(e, DATA + 0x100u, act, sizeof act);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_EXIT);
	ra = next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, KGENOME_EMU_OBS_EXC_RAISED);
	hd = next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, KGENOME_EMU_OBS_EXC_HANDLER);
	rs = next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, KGENOME_EMU_OBS_EXC_RESUMED);
	CK(ra && hd && rs && !next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, 0));
	if (ra && hd && rs) {
		CK(ra->code == 11 && ra->va == 0x10 && ra->pc == CODE + 0x19 && ra->exc_id == 1 && !ra->flags);
		CK(ra->text && !strcmp(ra->text, "read"));
		CK(hd->mech == KGENOME_EMU_OBS_E_SIGNAL && hd->target == CODE + 0x80 && hd->exc_id == 1);
		CK(rs->exc_id == 1 && rs->pc == CODE + 0x21 && rs->in_call != 0);   /* said by rt_sigreturn, a call */
	}
	kgenome_emu_free(e);

	e = mk(64, bare, sizeof bare, KGENOME_EMU_R | KGENOME_EMU_X);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_FAULT);
	at = 0;
	fe = next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, 0);
	CK(fe && fe->subkind == KGENOME_EMU_OBS_EXC_FAULT_END && fe->exc_id == 1 && fe->va == 0x10 && fe->pc == CODE &&
	   !fe->flags && fe->text && !strcmp(fe->text, "read"));
	kgenome_emu_free(e);
}

/* 9. EXCEPTIONS, Windows: a vectored handler takes an access violation and continues; the dispatch's scratch pages are the
 *    environment's own allocation (HOST: made outside any call). */
static void windows_exception(void)
{
	uint8_t img[0xa0] = {
		0xb8, 0, 0, 0, 0,                               /* 0x00 mov eax, AddVectoredExceptionHandler */
		0xb9, 0x01, 0x00, 0x00, 0x00,                   /* 0x05 mov ecx, 1                           */
		0xba, 0x80, 0x00, 0x40, 0x00,                   /* 0x0a mov edx, CODE+0x80                    */
		0x0f, 0x05,                                     /* 0x0f syscall                              */
		0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, /* 0x11 mov rax, [0x10]                       */
		0xf4                                            /* 0x19 hlt                                   */
	};
	static const uint8_t hnd[] = {
		0x48, 0x8b, 0x41, 0x08,                                         /* mov rax, [rcx+8] (ContextRecord) */
		0x48, 0xc7, 0x80, 0xf8, 0x00, 0x00, 0x00, 0x19, 0x00, 0x40, 0x00, /* ctx.Rip = CODE+0x19             */
		0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3                              /* return CONTINUE_EXECUTION        */
	};
	const unsigned veh = api_id("AddVectoredExceptionHandler");
	static struct log L;
	const struct kgenome_emu_obs_ev *al, *ra, *hd, *rs;
	struct kgenome_emu *e;
	unsigned at = 0;

	CK(veh != ~0u);
	if (veh == ~0u)
		return;
	put32(img + 1, kgenome_emu_win_api_trap(veh));
	memcpy(img + 0x80, hnd, sizeof hnd);
	e = mk(64, img, sizeof img, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	e->win_k32_base = 0x7ff800000000ull;
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED && kgenome_emu_get_rip(e) == CODE + 0x19);   /* hlt */
	al = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_ALLOC);
	ra = next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, KGENOME_EMU_OBS_EXC_RAISED);
	hd = next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, KGENOME_EMU_OBS_EXC_HANDLER);
	rs = next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, KGENOME_EMU_OBS_EXC_RESUMED);
	CK(al && ra && hd && rs);
	if (al && ra && hd && rs) {
		CK(al->flags == KGENOME_EMU_OBS_M_HOST && !al->in_call && al->pc == CODE + 0x11);
		CK(ra->code == 0xc0000005u && ra->va == 0x10 && ra->exc_id == 1 && !(ra->flags & KGENOME_EMU_OBS_E_RAISE));
		CK(hd->mech == KGENOME_EMU_OBS_E_VEH && hd->target == CODE + 0x80 && hd->exc_id == 1);
		CK(rs->exc_id == 1 && rs->pc == CODE + 0x19);
	}
	kgenome_emu_free(e);
}

/* 10. IMAGE: the loader models' answers, by what they answered with, and the names they had read. */
static void images(void)
{
	uint8_t code[] = {
		0xb8, 0, 0, 0, 0, 0xb9, 0x00, 0x00, 0x60, 0x00, 0x0f, 0x05,    /* 0x00 LoadLibraryA("advapi32")  */
		0x48, 0x89, 0xc3,                                               /* 0x0c mov rbx, rax              */
		0xb8, 0, 0, 0, 0, 0xb9, 0x10, 0x00, 0x60, 0x00, 0x0f, 0x05,    /* 0x0f LoadLibraryA("sbiedll")   */
		0xb8, 0, 0, 0, 0, 0x31, 0xc9, 0x0f, 0x05,                       /* 0x1b GetModuleHandleA(NULL)    */
		0xb8, 0, 0, 0, 0, 0x48, 0x89, 0xd9, 0xba, 0x20, 0x00, 0x60, 0x00, 0x0f, 0x05, /* 0x24 GetProcAddress(rbx, "FooBar") */
		0xf4
	};
	const unsigned ll = api_id("LoadLibraryA"), gm = api_id("GetModuleHandleA"), gp = api_id("GetProcAddress");
	static struct log L;
	const struct kgenome_emu_obs_ev *i1, *i2, *i3, *i4;
	struct kgenome_emu *e;
	unsigned at = 0;

	CK(ll != ~0u && gm != ~0u && gp != ~0u);
	if (ll == ~0u || gm == ~0u || gp == ~0u)
		return;
	put32(code + 1, kgenome_emu_win_api_trap(ll));
	put32(code + 16, kgenome_emu_win_api_trap(ll));
	put32(code + 28, kgenome_emu_win_api_trap(gm));
	put32(code + 37, kgenome_emu_win_api_trap(gp));
	e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	e->win_image_base = CODE;
	kgenome_emu_mem_wr(e, DATA, "advapi32", 9);
	kgenome_emu_mem_wr(e, DATA + 0x10u, "sbiedll", 8);
	kgenome_emu_mem_wr(e, DATA + 0x20u, "FooBar", 7);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	i1 = next_of(&L, &at, KGENOME_EMU_OBS_IMAGE, 0);
	i2 = next_of(&L, &at, KGENOME_EMU_OBS_IMAGE, 0);
	i3 = next_of(&L, &at, KGENOME_EMU_OBS_IMAGE, 0);
	i4 = next_of(&L, &at, KGENOME_EMU_OBS_IMAGE, 0);
	CK(i1 && i2 && i3 && i4);
	if (i1 && i2 && i3 && i4) {
		CK(i1->subkind == KGENOME_EMU_OBS_IMG_LOAD && i1->text && !strcmp(i1->text, "advapi32") && i1->target &&
		   i1->mech == KGENOME_EMU_OBS_I_NO_IMAGE && i1->in_call == 1);
		CK(i2->subkind == KGENOME_EMU_OBS_IMG_LOAD && i2->text && !strcmp(i2->text, "sbiedll") && !i2->target &&
		   i2->mech == KGENOME_EMU_OBS_I_ABSENT);
		CK(i3->subkind == KGENOME_EMU_OBS_IMG_QUERY && !i3->text && i3->target == CODE && i3->mech == KGENOME_EMU_OBS_I_SELF);
		CK(i4->subkind == KGENOME_EMU_OBS_IMG_RESOLVE && i4->text && !strcmp(i4->text, "FooBar") &&
		   i4->mech == KGENOME_EMU_OBS_I_MISS && i4->target);
	}
	kgenome_emu_free(e);
}

/* 11. A library's stub is the caller's region still: the call through it is the CALL record, no ENTER either way. */
static void module_stub(void)
{
	uint8_t code[] = {
		0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0,   /* 0x00 mov rax, <kernel32 stub> */
		0xff, 0xd0,                           /* 0x0a call rax                 */
		0xf4                                  /* 0x0c hlt                      */
	};
	uint8_t stub[] = { 0xb8, 0, 0, 0, 0, 0x0f, 0x05, 0xc3 };       /* GetTickCount trap; ret */
	const unsigned tick = api_id("GetTickCount");
	const uint64_t mod = kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 64);
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[2] = { 0 }, *x;
	struct kgenome_emu *e;
	unsigned at = 0, i;

	CK(tick != ~0u && mod != 0);
	if (tick == ~0u || !mod)
		return;
	for (i = 0; i < 8; i++)
		code[2 + i] = (uint8_t)(mod >> (8 * i));
	put32(stub + 1, kgenome_emu_win_api_trap(tick));
	e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_map(e, mod, stub, sizeof stub, 0x1000, KGENOME_EMU_R | KGENOME_EMU_X);
	kgenome_emu_win_set_module(e, KGENOME_EMU_WIN_MOD_K32, mod);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt, back in the caller */
	CK(pairs(&L, lv, 2) == 1);
	x = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);
	CK(x && x->pc == CODE && x->src == 0);                    /* the run's start */
	CK(next_of(&L, &at, KGENOME_EMU_OBS_EXEC, 0) == NULL);    /* nothing for the stub, nothing for the way back */
	kgenome_emu_free(e);
}

/* A guest's attempted port access is recorded before its ordinary privilege fault.
 * Observing the instruction must neither grant access nor change the stop. */
static void port_events(void)
{
	static const uint8_t insn[][2] = { { 0xe4, 0x42 }, { 0xe7, 0x41 } };
	for (unsigned i = 0; i < 2; i++) {
		struct kgenome_emu *e = mk(64, insn[i], 2, KGENOME_EMU_R | KGENOME_EMU_X);
		struct log L = { 0 };
		const struct kgenome_emu_obs_ev *ev;
		unsigned at = 0;

		CK(e != NULL);
		if (!e)
			continue;
		observe(e, &L);
		CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_FAULT);
		ev = next_of(&L, &at, KGENOME_EMU_OBS_IO, 0);
		CK(ev && ev->subkind == (i ? KGENOME_EMU_OBS_IO_PORT_OUT : KGENOME_EMU_OBS_IO_PORT_IN));
		CK(ev && ev->pc == CODE && ev->code == insn[i][1] && ev->span == (i ? 4u : 1u));
		CK(next_of(&L, &at, KGENOME_EMU_OBS_EXCEPTION, KGENOME_EMU_OBS_EXC_FAULT_END) != NULL);
		kgenome_emu_free(e);
	}
}

/* A modelled copy can write a read-only page. Its output crosses a
 * permission boundary, and both fragments must retain the true input. */
/* A COPY IS ONE RECORD (owner, 2026-12-16, review emu-memmove-callback-review.md): a copy the run makes (memcpy, memmove,
 * RtlMoveMemory) is said by MEM_COPY alone, one per run of destination pages with one permission, carrying that permission;
 * the store trace (MEM_WRITE) does not say it again and spends none of its ranges on it. It said every copy twice and a
 * backward copy once per 4 KiB chunk (8200 bytes: 3 ranges). A store of the program's own is still a MEM_WRITE. */
static void write_ranges(void)
{
	static const uint8_t data[] = { 1, 2, 3, 4 };
	struct kgenome_emu *e = mk(64, data, sizeof data, KGENOME_EMU_R | KGENOME_EMU_X);
	struct log L = { 0 };
	const struct kgenome_emu_obs_ev *c1, *c2, *c3, *plain;
	unsigned at = 0, k, n_write = 0, n_copy = 0;

	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_map(e, DATA + 0x1000, NULL, 0, 0x1000, KGENOME_EMU_R);
	observe(e, &L);
	e->ob.wr_left = 8;
	e->running = 1;
	CK(kgenome_emu_mem_copy(e, DATA + 0xffe, CODE, 4) == 4);           /* across RW- and R--: two records */
	CK(kgenome_emu_mem_copy(e, STACK + 4, STACK, 8200) == 8200);       /* backward, three chunks: one record */
	CK(kgenome_emu_mem_wr(e, DATA, data, sizeof data));
	/* A later permission change must not relabel the pending write. */
	CK(kgenome_emu_mem_protect(e, DATA, 0x1000, KGENOME_EMU_R));
	e->running = 0;
	for (k = 0; k < L.n; k++) {
		n_write += L.r[k].ev.kind == KGENOME_EMU_OBS_MEMORY && L.r[k].ev.subkind == KGENOME_EMU_OBS_MEM_WRITE;
		n_copy += L.r[k].ev.kind == KGENOME_EMU_OBS_MEMORY && L.r[k].ev.subkind == KGENOME_EMU_OBS_MEM_COPY;
	}
	CK(n_write == 1u && n_copy == 3u);
	CK(e->ob.wr_left == 7u);                                            /* the store trace spent one range: the store */
	c1 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_COPY);
	c2 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_COPY);
	c3 = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_COPY);
	at = 0;
	plain = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_WRITE);
	CK(c1 && c1->buf == CODE && c1->va == DATA + 0xffe && c1->span == 2 && c1->len == 2 && c1->prot == (KGENOME_EMU_R | KGENOME_EMU_W));
	CK(c2 && c2->buf == CODE + 2 && c2->va == DATA + 0x1000 && c2->span == 2 && c2->prot == KGENOME_EMU_R);
	CK(c3 && c3->buf == STACK && c3->va == STACK + 4 && c3->span == 8200 && c3->prot == (KGENOME_EMU_R | KGENOME_EMU_W));
	CK(plain && plain->va == DATA && plain->span == 4 && plain->src == 0 && plain->prot == (KGENOME_EMU_R | KGENOME_EMU_W));
	kgenome_emu_free(e);
}

/* The observed copy covers only the completed bytes. No adjacent page is mapped. */
static void copy_event(void)
{
	static const uint8_t data[] = { 0, 1, 2, 3 };
	struct kgenome_emu *e = mk(64, data, sizeof data, KGENOME_EMU_R | KGENOME_EMU_W);
	struct log L = { 0 };
	const struct kgenome_emu_obs_ev *ev;
	unsigned at = 0;

	CK(e != NULL);
	if (!e)
		return;
	observe(e, &L);
	CK(kgenome_emu_mem_copy(e, CODE+1, CODE, 3) == 3);
	ev = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_COPY);
	CK(ev && ev->buf == CODE && ev->va == CODE+1 && ev->len == 3 && ev->span == 3);
	CK(!kgenome_emu_mem_copy(e, CODE, 0, 3));
	CK(!next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_COPY));
	kgenome_emu_free(e);
}

/* 12. AN IMAGE IN AN ALLOCATION: a loader maps the header page and the code page as two adjacent mappings (UPX does), writes the
 *     header, runs the code, then makes the header page executable. The ENTER into the code page says IMAGE_HEAD (the header is
 *     at the start of the run of adjacent mappings, not of the record that runs) and so does the PROTECT; with the header
 *     bytes zeroed neither does. Source /mnt/games/normtest/obs2/imghead.s. */
static void image_head(int with_header)
{
	uint8_t code[] = {
		0xb8, 0x09, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x00, 0x50, 0x00, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x03, 0x00, 0x00, 0x00,
		0x41, 0xba, 0x32, 0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05,   /* mmap(0x500000, RW, FIXED) */
		0xc7, 0x04, 0x25, 0x00, 0x00, 0x50, 0x00, 0x7f, 0x45, 0x4c, 0x46,                                           /* 0x26 [0x500000] = "\177ELF" */
		0xb8, 0x09, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x10, 0x50, 0x00, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00,
		0x41, 0xba, 0x32, 0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05,   /* mmap(0x501000, RWX, FIXED) */
		0xc6, 0x04, 0x25, 0x00, 0x10, 0x50, 0x00, 0xc3,                                                             /* [0x501000] = ret */
		0xb8, 0x00, 0x10, 0x50, 0x00, 0xff, 0xd0,                                                                   /* call 0x501000 */
		0xb8, 0x0a, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x00, 0x50, 0x00, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x05, 0x00, 0x00, 0x00,
		0x0f, 0x05,                                                                                                 /* mprotect(0x500000, R-X) */
		0xf4
	};
	static struct log L;
	const struct kgenome_emu_obs_ev *x, *pr;
	struct kgenome_emu *e;
	unsigned at = 0;

	if (!with_header)
		memset(code + 0x2d, 0, 4);
	e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	x = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);   /* the run's start (no layout: OTHER) */
	CK(x && x->pc == CODE && !(x->flags & KGENOME_EMU_OBS_X_IMAGE_HEAD));
	x = next_of(&L, &at, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER);   /* the code page */
	CK(x && x->pc == 0x501000u && (x->flags & KGENOME_EMU_OBS_X_DYNAMIC) && x->va == 0x501000u);
	if (x)
		CK(!!(x->flags & KGENOME_EMU_OBS_X_IMAGE_HEAD) == with_header);
	pr = next_of(&L, &at, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_PROTECT);
	CK(pr && pr->va == 0x500000u && (pr->prot & KGENOME_EMU_X));
	if (pr)
		CK(!!(pr->flags & KGENOME_EMU_OBS_M_IMAGE_HEAD) == with_header);
	kgenome_emu_free(e);
}

/* A call's argument that reads as a string is said with the call (text, `code` its index) at ENTER and LEAVE, and whether the run
 * wrote its page (C_WRITTEN: built or decoded while it ran) or it is UTF-16 (C_WIDE). Source: /mnt/games/normtest/obs3/argtext.s:
 * open("/dev/watchdog") built in a data page, open("/etc/passwd") from the code bytes, open(L"abcd"), open("ab") (too short). */
static void arg_text(void)
{
	static const uint8_t code[] = {
		0xc7, 0x04, 0x25, 0x00, 0x00, 0x60, 0x00, 0x2f, 0x64, 0x65, 0x76, 0xc7, 0x04, 0x25, 0x04, 0x00, 0x60, 0x00, 0x2f,
		0x77, 0x61, 0x74, 0xc7, 0x04, 0x25, 0x08, 0x00, 0x60, 0x00, 0x63, 0x68, 0x64, 0x6f, 0xc7, 0x04, 0x25, 0x0c, 0x00,
		0x60, 0x00, 0x67, 0x00, 0x00, 0x00, 0xc7, 0x04, 0x25, 0x00, 0x01, 0x60, 0x00, 0x61, 0x00, 0x62, 0x00, 0xc7, 0x04,
		0x25, 0x04, 0x01, 0x60, 0x00, 0x63, 0x00, 0x64, 0x00, 0xc7, 0x04, 0x25, 0x00, 0x02, 0x60, 0x00, 0x61, 0x62, 0x00,
		0x00, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x00, 0x60, 0x00, 0x31, 0xf6, 0x31, 0xd2, 0x0f, 0x05, 0xb8, 0x02,
		0x00, 0x00, 0x00, 0x48, 0x8d, 0x3d, 0x1b, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xbf, 0x00,
		0x01, 0x60, 0x00, 0x0f, 0x05, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x02, 0x60, 0x00, 0x0f, 0x05, 0xf4, 0x2f,
		0x65, 0x74, 0x63, 0x2f, 0x70, 0x61, 0x73, 0x73, 0x77, 0x64, 0x00
	};
	static const struct { const char *text; uint32_t flags; } want[4] = {
		{ "/dev/watchdog", KGENOME_EMU_OBS_C_WRITTEN }, { "/etc/passwd", 0 },
		{ "abcd", KGENOME_EMU_OBS_C_WRITTEN | KGENOME_EMU_OBS_C_WIDE }, { NULL, 0 } };
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[8];
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);
	unsigned n, i, enter = 0;

	CK(e != NULL);
	if (!e)
		return;
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	n = pairs(&L, lv, 8);
	CK(n == 4);
	for (i = 0; i < n && i < 4; i++) {
		if (!want[i].text) {
			CK(lv[i]->text == NULL);
			continue;
		}
		CK(lv[i]->text && !strcmp(lv[i]->text, want[i].text));
		CK(lv[i]->code == 0 && (lv[i]->flags & (KGENOME_EMU_OBS_C_WRITTEN | KGENOME_EMU_OBS_C_WIDE)) == want[i].flags);
	}
	for (i = 0; i < L.n; i++)       /* ENTER carries it too: a call that never returns is still said */
		if (L.r[i].who == 'o' && L.r[i].ev.kind == KGENOME_EMU_OBS_CALL && L.r[i].ev.phase == KGENOME_EMU_OBS_ENTER &&
		    L.r[i].ev.text && !strcmp(L.r[i].ev.text, "/dev/watchdog"))
			enter++;
	CK(enter == 1);
	kgenome_emu_free(e);
}

/* 11b. WHICH ARGUMENTS, AND WHICH STRING (owner, 2026-12-15: "read(...) = 0x400 slot[1]="vertical-tab"" was the old contents of the
 * buffer read was about to fill). read(3, DATA, 16) over a buffer holding "old-text": the text is what the call wrote there (the
 * file's bytes, C_OUT), never the old contents; fd and buffer are known (nucleo: fd0 buf1, and the answer wrote the buffer), the
 * count is not. write(1, DATA+0x100, 8): its source "out-text" is its input, at argument 1. read(0, DATA, 8) is end of file and
 * writes nothing: no text, though the buffer still holds the file's bytes. */
static void arg_out(void)
{
	static const uint8_t code[] = {
		0xc7, 0x04, 0x25, 0x00, 0x00, 0x60, 0x00, 0x6f, 0x6c, 0x64, 0x2d, 0xc7, 0x04, 0x25, 0x04, 0x00, 0x60, 0x00, 0x74, 0x65,
		0x78, 0x74, 0xc7, 0x04, 0x25, 0x00, 0x01, 0x60, 0x00, 0x6f, 0x75, 0x74, 0x2d, 0xc7, 0x04, 0x25, 0x04, 0x01, 0x60, 0x00,
		0x74, 0x65, 0x78, 0x74, 0xb8, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x03, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x00, 0x60, 0x00, 0xba,
		0x10, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x01, 0x60,
		0x00, 0xba, 0x08, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x31, 0xff, 0xbe, 0x00, 0x00, 0x60, 0x00,
		0xba, 0x08, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xf4
	};      /* mov [DATA],"old-text"; mov [DATA+0x100],"out-text"; read(3,DATA,16); write(1,DATA+0x100,8); read(0,DATA,8); hlt */
	static const uint8_t file[] = "file-bytes-here";
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[4] = { 0 };
	struct kgenome_emu *e = mk(64, code, sizeof code, KGENOME_EMU_R | KGENOME_EMU_X);

	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_set_self(e, file, sizeof file);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_UNSUPPORTED);   /* hlt */
	CK(pairs(&L, lv, 4) == 3);
	if (lv[0] && lv[1] && lv[2]) {
		/* fd and buffer (nucleo: fd0 buf1), and the count: the answer took argument 2, so 0..2 are the call's; 3.. are not */
		CK(lv[0]->ret == 16 && lv[0]->arg_known == 7u && !lv[0]->arg_count_known);
		CK(lv[0]->text && !strcmp(lv[0]->text, "file-bytes-here") && lv[0]->code == 1 &&
		   (lv[0]->flags & KGENOME_EMU_OBS_C_OUT));
		CK(lv[1]->text && !strcmp(lv[1]->text, "out-text") && lv[1]->code == 1 && !(lv[1]->flags & KGENOME_EMU_OBS_C_OUT) &&
		   (lv[1]->arg_known & 3u) == 3u);
		CK(lv[2]->ret == 0 && lv[2]->text == NULL);
	}
	kgenome_emu_free(e);
}

/* 12. The peer a socket call was given (net_*), read at ENTER: Linux amd64 (its own socket model: emu_sys_net.c), i386
 * through socketcall's argument array, Windows connect; IPv4 and IPv6 (Linux family 10, Windows 23); a descriptor that is
 * not a socket is refused (-ENOTSOCK) and its address is still read; a read of a socket is the end of the stream. */
struct asm_buf { uint8_t b[256]; unsigned n; };

static void op_imm(struct asm_buf *a, uint8_t op, uint32_t v)
{
	a->b[a->n++] = op;
	put32(a->b + a->n, v);
	a->n += 4;
}

static void op_raw(struct asm_buf *a, const char *hex)
{
	unsigned v;

	while (*hex && sscanf(hex, "%2x", &v) == 1) {
		a->b[a->n++] = (uint8_t)v;
		hex += hex[2] ? 3 : 2;
	}
}

static const uint8_t SA4[16] = { 2, 0, 0x11, 0x5c, 1, 2, 3, 4 };                       /* 1.2.3.4:4444 */
static const uint8_t V6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };                   /* 2001:db8::1 */

static void put_sa6(struct kgenome_emu *e, uint64_t at, uint16_t fam)
{
	uint8_t sa[28] = { (uint8_t)fam, (uint8_t)(fam >> 8), 0x01, 0xbb };                  /* port 443 */

	memcpy(sa + 8, V6, 16);
	kgenome_emu_mem_wr(e, at, sa, sizeof sa);
}

static int peer4(const struct kgenome_emu_obs_ev *ev)
{
	return ev->net_family == KGENOME_EMU_OBS_NET_IPV4 && ev->net_port == 4444 && !memcmp(ev->net_addr, SA4 + 4, 4);
}

static void sockets(void)
{
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[8] = { 0 };
	struct asm_buf a = { .n = 0 };
	struct kgenome_emu *e;
	unsigned k, conn;

	/* amd64 */
	op_imm(&a, 0xb8, 41); op_imm(&a, 0xbf, 2); op_imm(&a, 0xbe, 1); op_raw(&a, "31 d2 0f 05 89 c3");     /* socket(2,1,0) */
	op_imm(&a, 0xb8, 42); op_raw(&a, "89 df"); op_imm(&a, 0xbe, DATA); op_imm(&a, 0xba, 16); op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, 42); op_raw(&a, "89 df"); op_imm(&a, 0xbe, DATA + 0x20); op_imm(&a, 0xba, 28); op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, 42); op_imm(&a, 0xbf, 5); op_imm(&a, 0xbe, DATA); op_imm(&a, 0xba, 16); op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, 0); op_raw(&a, "89 df"); op_imm(&a, 0xbe, DATA + 0x100); op_imm(&a, 0xba, 16); op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, 44); op_raw(&a, "89 df"); op_imm(&a, 0xbe, DATA + 0x100); op_imm(&a, 0xba, 3);
	op_raw(&a, "45 31 d2 41 b8"); put32(a.b + a.n, DATA); a.n += 4; op_raw(&a, "41 b9 10 00 00 00 0f 05");   /* sendto */
	op_imm(&a, 0xb8, 231); op_raw(&a, "31 ff 0f 05 f4");
	e = mk(64, a.b, a.n, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_mem_wr(e, DATA, SA4, sizeof SA4);
	put_sa6(e, DATA + 0x20, 10);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_EXIT);
	CK(pairs(&L, lv, 8) == 7);
	if (lv[0] && lv[1] && lv[2] && lv[3] && lv[4] && lv[5]) {
		CK(lv[0]->ret == 16 && lv[0]->model == KGENOME_EMU_OBS_MODELLED && !lv[0]->net_family);
		CK(lv[1]->ret == 0 && lv[1]->cap == KGENOME_NUCLEO_NET_CONNECT && peer4(lv[1]));
		CK(lv[2]->ret == 0 && lv[2]->net_family == KGENOME_EMU_OBS_NET_IPV6 && lv[2]->net_port == 443 &&
		   !memcmp(lv[2]->net_addr, V6, 16));
		CK(lv[3]->ret == (uint64_t)-88 && peer4(lv[3]));            /* not a socket: refused, the address still said */
		CK(lv[4]->ret == 0 && !lv[4]->net_family);                  /* read of a socket: the end of the stream */
		CK(lv[5]->ret == 3 && peer4(lv[5]));                        /* sendto: argument 4 */
		/* the address IS the argument: the report writes the peer in its place (owner, 2026-12-15) */
		CK(lv[1]->net_arg == 2 && (lv[1]->arg_known & 2u) && lv[5]->net_arg == 5 && (lv[5]->arg_known & 16u));
	}
	kgenome_emu_free(e);

	/* i386: socketcall(SYS_SOCKET, {2,1,0}), then socketcall(SYS_CONNECT, {fd, DATA, 16}) */
	a.n = 0;
	op_imm(&a, 0xb8, 102); op_imm(&a, 0xbb, 1); op_imm(&a, 0xb9, DATA + 0x200); op_raw(&a, "cd 80");
	op_imm(&a, 0xa3, DATA + 0x210);                                                         /* mov [DATA+0x210], eax */
	op_imm(&a, 0xb8, 102); op_imm(&a, 0xbb, 3); op_imm(&a, 0xb9, DATA + 0x210); op_raw(&a, "cd 80");
	op_imm(&a, 0xb8, 1); op_raw(&a, "31 db cd 80 f4");
	e = mk(32, a.b, a.n, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	{
		const uint32_t sock_args[3] = { 2, 1, 0 }, conn_args[3] = { 0, (uint32_t)DATA, 16 };

		kgenome_emu_mem_wr(e, DATA, SA4, sizeof SA4);
		kgenome_emu_mem_wr(e, DATA + 0x200, sock_args, sizeof sock_args);
		kgenome_emu_mem_wr(e, DATA + 0x210, conn_args, sizeof conn_args);
	}
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_EXIT);
	CK(pairs(&L, lv, 8) == 3);
	if (lv[0] && lv[1]) {
		CK(lv[0]->id == 102 && lv[0]->ret == 16 && !lv[0]->net_family);
		CK(lv[1]->id == 102 && lv[1]->cap == KGENOME_NUCLEO_NET_CONNECT && lv[1]->ret == 0 && peer4(lv[1]));
		CK(lv[1]->net_arg == 0);    /* a word of socketcall's array, no argument of the call: said beside it */
	}
	kgenome_emu_free(e);

	/* Windows: connect(0x100, DATA, 16), connect(0x100, DATA+0x20 AF_INET6=23, 28), connect with Linux's 10: not read */
	conn = api_id("connect");
	CK(conn != ~0u);
	if (conn == ~0u)
		return;
	a.n = 0;
	for (k = 0; k < 3; k++) {
		op_imm(&a, 0xb8, kgenome_emu_win_api_trap(conn));
		op_imm(&a, 0xb9, 0x100);
		op_imm(&a, 0xba, k == 0 ? DATA : k == 1 ? DATA + 0x20 : DATA + 0x60);
		op_raw(&a, "41 b8 10 00 00 00 0f 05");
	}
	op_raw(&a, "f4");
	e = mk(64, a.b, a.n, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_mem_wr(e, DATA, SA4, sizeof SA4);
	put_sa6(e, DATA + 0x20, 23);
	put_sa6(e, DATA + 0x60, 10);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	(void)kgenome_emu_run(e);
	CK(pairs(&L, lv, 8) == 3);
	if (lv[0] && lv[1] && lv[2]) {
		CK(lv[0]->abi == KGENOME_EMU_OBS_ABI_WINAPI && peer4(lv[0]));
		CK(lv[1]->net_family == KGENOME_EMU_OBS_NET_IPV6 && lv[1]->net_port == 443 && !memcmp(lv[1]->net_addr, V6, 16));
		CK(!lv[2]->net_family);
	}
	kgenome_emu_free(e);
}

/* 12b. What a program asks of its own socket (emu_sys_net.c): getsockname answers an IPv4 address with no address and no port
 * yet (16 bytes, cut to the caller's length, the length set to 16), getsockopt answers the int 0 (SO_ERROR: the connect
 * went through), a descriptor that is not a socket is -ENOTSOCK; i386 reaches both through socketcall's array (6, 15). */
static void sock_ask_check(struct kgenome_emu *e, const struct kgenome_emu_obs_ev *const *lv)
{
	uint8_t sa[16], want[16] = { 2, 0 };
	uint32_t len = 0, val = ~0u, vlen = 0;

	CK(lv[1]->ret == 0 && lv[2]->ret == 0);
	CK(kgenome_emu_mem_rd(e, DATA + 0x300, sa, sizeof sa) && !memcmp(sa, want, sizeof sa));
	CK(kgenome_emu_mem_rd(e, DATA + 0x340, &len, 4) && len == 16u);
	CK(kgenome_emu_mem_rd(e, DATA + 0x380, &val, 4) && val == 0u);
	CK(kgenome_emu_mem_rd(e, DATA + 0x390, &vlen, 4) && vlen == 4u);
}

static void sock_ask(void)
{
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[8] = { 0 };
	struct asm_buf a = { .n = 0 };
	struct kgenome_emu *e;
	static const uint8_t junk[16] = { 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee };
	const uint32_t l16 = 16, l4 = 4;

	/* amd64: socket, getsockname(fd, DATA+0x300, DATA+0x340), getsockopt(fd, SOL_SOCKET, SO_ERROR, DATA+0x380, DATA+0x390),
	 * getsockname(5, ...) */
	op_imm(&a, 0xb8, 41); op_imm(&a, 0xbf, 2); op_imm(&a, 0xbe, 1); op_raw(&a, "31 d2 0f 05 89 c3");
	op_imm(&a, 0xb8, 51); op_raw(&a, "89 df"); op_imm(&a, 0xbe, DATA + 0x300); op_imm(&a, 0xba, DATA + 0x340); op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, 55); op_raw(&a, "89 df"); op_imm(&a, 0xbe, 1); op_imm(&a, 0xba, 4);
	op_raw(&a, "41 ba"); put32(a.b + a.n, DATA + 0x380); a.n += 4; op_raw(&a, "41 b8"); put32(a.b + a.n, DATA + 0x390); a.n += 4;
	op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, 51); op_imm(&a, 0xbf, 5); op_imm(&a, 0xbe, DATA + 0x300); op_imm(&a, 0xba, DATA + 0x340); op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, 46); op_raw(&a, "89 df"); op_imm(&a, 0xbe, DATA + 0x400); op_raw(&a, "31 d2 0f 05");   /* sendmsg */
	op_imm(&a, 0xb8, 231); op_raw(&a, "31 ff 0f 05 f4");
	e = mk(64, a.b, a.n, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_mem_wr(e, DATA + 0x300, junk, sizeof junk);
	kgenome_emu_mem_wr(e, DATA + 0x340, &l16, 4);
	kgenome_emu_mem_wr(e, DATA + 0x380, junk, 4);
	kgenome_emu_mem_wr(e, DATA + 0x390, &l4, 4);
	{       /* msghdr {name 0, 0, iov DATA+0x480, iovlen 2, ...}, iovec {DATA, 5}, {DATA, 7} */
		const uint64_t mh[7] = { 0, 0, DATA + 0x480, 2, 0, 0, 0 }, iov[4] = { DATA, 5, DATA, 7 };

		kgenome_emu_mem_wr(e, DATA + 0x400, mh, sizeof mh);
		kgenome_emu_mem_wr(e, DATA + 0x480, iov, sizeof iov);
	}
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_EXIT);
	CK(pairs(&L, lv, 8) == 6);
	if (lv[1] && lv[2] && lv[3] && lv[4]) {
		sock_ask_check(e, lv);
		CK(lv[3]->ret == (uint64_t)-88);
		CK(lv[4]->ret == 12u);          /* sendmsg: every byte of its two pieces taken */
	}
	kgenome_emu_free(e);

	/* i386: socketcall(SYS_SOCKET), socketcall(SYS_GETSOCKNAME, {fd, sa, &len}), socketcall(SYS_GETSOCKOPT, {fd, 1, 4, &v, &vlen}) */
	a.n = 0;
	op_imm(&a, 0xb8, 102); op_imm(&a, 0xbb, 1); op_imm(&a, 0xb9, DATA + 0x200); op_raw(&a, "cd 80");
	op_imm(&a, 0xa3, DATA + 0x210); op_imm(&a, 0xa3, DATA + 0x220);
	op_imm(&a, 0xb8, 102); op_imm(&a, 0xbb, 6); op_imm(&a, 0xb9, DATA + 0x210); op_raw(&a, "cd 80");
	op_imm(&a, 0xb8, 102); op_imm(&a, 0xbb, 15); op_imm(&a, 0xb9, DATA + 0x220); op_raw(&a, "cd 80");
	op_imm(&a, 0xa1, DATA + 0x210); op_imm(&a, 0xa3, DATA + 0x240);                       /* the socket into sendmsg's array */
	op_imm(&a, 0xb8, 102); op_imm(&a, 0xbb, 16); op_imm(&a, 0xb9, DATA + 0x240); op_raw(&a, "cd 80");   /* sendmsg */
	op_imm(&a, 0xb8, 1); op_raw(&a, "31 db cd 80 f4");
	e = mk(32, a.b, a.n, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	{
		const uint32_t sock_args[3] = { 2, 1, 0 }, name_args[3] = { 0, (uint32_t)DATA + 0x300, (uint32_t)DATA + 0x340 },
			       opt_args[5] = { 0, 1, 4, (uint32_t)DATA + 0x380, (uint32_t)DATA + 0x390 };

		kgenome_emu_mem_wr(e, DATA + 0x200, sock_args, sizeof sock_args);
		kgenome_emu_mem_wr(e, DATA + 0x210, name_args, sizeof name_args);
		kgenome_emu_mem_wr(e, DATA + 0x220, opt_args, sizeof opt_args);
	}
	{       /* socketcall's {fd, msg, 0}: fd is copied into word 0 at run time */
		const uint32_t msg_args[3] = { 0, (uint32_t)DATA + 0x400, 0 }, mh[7] = { 0, 0, (uint32_t)DATA + 0x480, 1, 0, 0, 0 },
			       iov[2] = { (uint32_t)DATA, 9 };

		kgenome_emu_mem_wr(e, DATA + 0x240, msg_args, sizeof msg_args);
		kgenome_emu_mem_wr(e, DATA + 0x400, mh, sizeof mh);
		kgenome_emu_mem_wr(e, DATA + 0x480, iov, sizeof iov);
	}
	kgenome_emu_mem_wr(e, DATA + 0x300, junk, sizeof junk);
	kgenome_emu_mem_wr(e, DATA + 0x340, &l16, 4);
	kgenome_emu_mem_wr(e, DATA + 0x380, junk, 4);
	kgenome_emu_mem_wr(e, DATA + 0x390, &l4, 4);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_EXIT);
	CK(pairs(&L, lv, 8) == 5);
	if (lv[1] && lv[2] && lv[3]) {
		sock_ask_check(e, lv);
		CK(lv[3]->ret == 9u);           /* i386 sendmsg: the 32-bit msghdr and iovec */
	}
	kgenome_emu_free(e);
}

/* 13. A name the program resolves and then connects to: the connect says the NAME (KGENOME_EMU_OBS_C_RESOLVED, text), the
 * address being the resolver's own answer (198.18.0.0/15, emu_win_net.c); a dotted name is its own address and says
 * nothing more; htons and inet_addr answer as ws2_32 does. */
/* The LEAVE of every call in order, whatever happened inside it (an allocation is a MEMORY record between ENTER and LEAVE). */
static unsigned leaves(const struct log *L, const struct kgenome_emu_obs_ev **leave, unsigned max)
{
	unsigned i, n = 0;

	for (i = 0; i < L->n; i++)
		if (L->r[i].who == 'o' && L->r[i].ev.kind == KGENOME_EMU_OBS_CALL && L->r[i].ev.phase == KGENOME_EMU_OBS_LEAVE) {
			if (n < max)
				leave[n] = &L->r[i].ev;
			n++;
		}
	return n;
}

static void resolved(void)
{
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[8] = { 0 };
	struct asm_buf a = { .n = 0 };
	const unsigned ghbn = export_flat("gethostbyname"), gai = export_flat("getaddrinfo"), hs = export_flat("htons"),
		       ia = export_flat("inet_addr"), conn = api_id("connect");
	static const uint8_t sa[16] = { 2, 0, 0x01, 0xbb };     /* :443, the address filled from the HOSTENT */
	struct kgenome_emu *e;
	unsigned k;

	CK(ghbn != ~0u && gai != ~0u && hs != ~0u && ia != ~0u && conn != ~0u);
	if (ghbn == ~0u || gai == ~0u || hs == ~0u || ia == ~0u || conn == ~0u)
		return;
	for (k = 0; k < 2; k++) {       /* gethostbyname(name) then connect(0x100, sa with h_addr_list[0][0], 16) */
		op_imm(&a, 0xb8, kgenome_emu_win_export_trap(ghbn));
		op_imm(&a, 0xb9, k ? DATA + 0x340 : DATA + 0x300);
		op_raw(&a, "0f 05 48 8b 40 18 48 8b 00 8b 00 89 04 25");
		put32(a.b + a.n, DATA + 0x84); a.n += 4;
		op_imm(&a, 0xb8, kgenome_emu_win_api_trap(conn)); op_imm(&a, 0xb9, 0x100); op_imm(&a, 0xba, DATA + 0x80);
		op_raw(&a, "41 b8 10 00 00 00 0f 05");
	}
	/* getaddrinfo("evil.example.org", "8080", NULL, DATA+0x400) then connect(0x100, res->ai_addr, 16) */
	op_imm(&a, 0xb8, kgenome_emu_win_export_trap(gai)); op_imm(&a, 0xb9, DATA + 0x380); op_imm(&a, 0xba, DATA + 0x3c0);
	op_raw(&a, "45 31 c0 41 b9"); put32(a.b + a.n, DATA + 0x400); a.n += 4; op_raw(&a, "0f 05");
	op_raw(&a, "48 8b 04 25"); put32(a.b + a.n, DATA + 0x400); a.n += 4; op_raw(&a, "48 8b 50 20");
	op_imm(&a, 0xb8, kgenome_emu_win_api_trap(conn)); op_imm(&a, 0xb9, 0x100); op_raw(&a, "41 b8 10 00 00 00 0f 05");
	op_imm(&a, 0xb8, kgenome_emu_win_export_trap(hs)); op_imm(&a, 0xb9, 0x115c); op_raw(&a, "0f 05");
	op_imm(&a, 0xb8, kgenome_emu_win_export_trap(ia)); op_imm(&a, 0xb9, DATA + 0x3d0); op_raw(&a, "0f 05 f4");
	e = mk(64, a.b, a.n, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_mem_wr(e, DATA + 0x80, sa, sizeof sa);
	kgenome_emu_mem_wr(e, DATA + 0x300, "c2.example.com", 15);
	kgenome_emu_mem_wr(e, DATA + 0x340, "10.1.2.3", 9);
	kgenome_emu_mem_wr(e, DATA + 0x380, "evil.example.org", 17);
	kgenome_emu_mem_wr(e, DATA + 0x3c0, "8080", 5);
	kgenome_emu_mem_wr(e, DATA + 0x3d0, "1.2.3.4", 8);
	memset(&L, 0, sizeof L);
	observe(e, &L);
	(void)kgenome_emu_run(e);
	CK(leaves(&L, lv, 8) == 8 && !L.over);
	if (lv[0] && lv[1] && lv[2] && lv[3] && lv[4] && lv[5] && lv[6] && lv[7]) {
		static const uint8_t first[4] = { 198, 18, 0, 1 }, second[4] = { 198, 18, 0, 2 }, own[4] = { 10, 1, 2, 3 };

		CK(lv[0]->ret != 0 && lv[0]->text && !strcmp(lv[0]->text, "c2.example.com") &&
		   lv[0]->model == KGENOME_EMU_OBS_PARTIAL);
		CK(lv[1]->net_family == KGENOME_EMU_OBS_NET_IPV4 && lv[1]->net_port == 443 && !memcmp(lv[1]->net_addr, first, 4));
		CK(lv[1]->text && !strcmp(lv[1]->text, "c2.example.com") && lv[1]->flags == KGENOME_EMU_OBS_C_RESOLVED &&
		   lv[1]->code == 1);
		CK(lv[3]->net_family == KGENOME_EMU_OBS_NET_IPV4 && !memcmp(lv[3]->net_addr, own, 4));
		CK(!lv[3]->text && !(lv[3]->flags & KGENOME_EMU_OBS_C_RESOLVED));     /* a dotted name: its own address */
		CK(lv[4]->ret == 0);
		CK(lv[5]->net_port == 8080 && !memcmp(lv[5]->net_addr, second, 4) && lv[5]->text &&
		   !strcmp(lv[5]->text, "evil.example.org") && (lv[5]->flags & KGENOME_EMU_OBS_C_RESOLVED));
		CK(lv[6]->ret == 0x5c11);
		CK(lv[7]->ret == 0x04030201u);
	}
	kgenome_emu_free(e);
}

/* 14. The name a DNS query asks for, from a sendto to port 53 (KGENOME_EMU_OBS_C_DNS_QUERY): a query is read, a response
 * (QR set), a packet to another port, a compression pointer and a name that does not end inside the length are not. */
static void dns_query(void)
{
	static const uint8_t q[] = { 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
				     2, 'c', '2', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'n', 'e', 't', 0, 0, 1, 0, 1 };
	static const uint8_t sa53[16] = { 2, 0, 0, 53, 127, 0, 0, 1 }, sa80[16] = { 2, 0, 0, 80, 127, 0, 0, 1 };
	static struct log L;
	const struct kgenome_emu_obs_ev *lv[8] = { 0 };
	struct asm_buf a = { .n = 0 };
	struct kgenome_emu *e;
	uint8_t pk[sizeof q];
	unsigned k;

	/* socket, then five sendto(fd, DATA+0x100+0x40*k, len_k, 0, sa, 16) */
	op_imm(&a, 0xb8, 41); op_imm(&a, 0xbf, 2); op_imm(&a, 0xbe, 2); op_raw(&a, "31 d2 0f 05 89 c3");
	for (k = 0; k < 5; k++) {
		op_imm(&a, 0xb8, 44); op_raw(&a, "89 df"); op_imm(&a, 0xbe, DATA + 0x100 + 0x40 * k);
		op_imm(&a, 0xba, k == 4 ? (uint32_t)sizeof q - 6u : (uint32_t)sizeof q);
		op_raw(&a, "45 31 d2 41 b8"); put32(a.b + a.n, k == 2 ? DATA + 0x10 : DATA); a.n += 4;
		op_raw(&a, "41 b9 10 00 00 00 0f 05");
	}
	op_imm(&a, 0xb8, 231); op_raw(&a, "31 ff 0f 05 f4");
	e = mk(64, a.b, a.n, KGENOME_EMU_R | KGENOME_EMU_X);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_mem_wr(e, DATA, sa53, sizeof sa53);
	kgenome_emu_mem_wr(e, DATA + 0x10, sa80, sizeof sa80);
	kgenome_emu_mem_wr(e, DATA + 0x100, q, sizeof q);              /* 0: a query */
	memcpy(pk, q, sizeof q);
	pk[2] |= 0x80u;
	kgenome_emu_mem_wr(e, DATA + 0x140, pk, sizeof pk);            /* 1: a response */
	kgenome_emu_mem_wr(e, DATA + 0x180, q, sizeof q);              /* 2: the query, to port 80 */
	memcpy(pk, q, sizeof q);
	pk[15] = 0xc0;
	kgenome_emu_mem_wr(e, DATA + 0x1c0, pk, sizeof pk);            /* 3: a label of 0xc0 (a pointer) */
	kgenome_emu_mem_wr(e, DATA + 0x200, q, sizeof q);              /* 4: the query, cut before its name ends */
	memset(&L, 0, sizeof L);
	observe(e, &L);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_EXIT);
	CK(leaves(&L, lv, 8) == 7);
	if (lv[1] && lv[2] && lv[3] && lv[4] && lv[5]) {
		CK(lv[1]->net_port == 53 && lv[1]->text && !strcmp(lv[1]->text, "c2.example.net") &&
		   lv[1]->flags == KGENOME_EMU_OBS_C_DNS_QUERY);
		for (k = 2; k <= 5; k++)
			CK(lv[k]->net_family == KGENOME_EMU_OBS_NET_IPV4 && !(lv[k]->flags & KGENOME_EMU_OBS_C_DNS_QUERY));
		CK(lv[3]->net_port == 80);
	}
	kgenome_emu_free(e);
}

int main(void)
{
	write_ranges();
	copy_event();
	port_events();
	linux_calls();
	refusals();
	windows_calls();
	layer(KGENOME_EMU_ACT_CONTINUE);
	layer(KGENOME_EMU_ACT_CAPTURE_STOP);
	exec_regions();
	protect_and_remap();
	self_modified();
	segments();
	linux_exceptions();
	windows_exception();
	images();
	module_stub();
	image_head(1);
	image_head(0);
	arg_text();
	arg_out();
	sockets();
	sock_ask();
	resolved();
	dns_query();
	if (hk_fails)
		printf("emu_obs: FAIL\n");
	else
		printf("emu_obs: ok\n");
	return hk_fails != 0;
}
