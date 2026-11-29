/*
 * ca_procscan - THE ONE PROCESS WALK (libkoforbit/proc/kofprocscan.h) and CA's use of it, with a FAKE WALK (struct
 * kof_walk_api built here) and the test database.
 *
 *   routine   every process record, file and run of bytes reaches the engine once per item, under the names --scan-procs
 *             always used ("pid:N/comm", "pid:N/comm//LABEL@addr"); the callbacks see every item, a region item is never
 *             scanned, a declined item is counted and not scanned; a walk that cannot open answers -1 with its error
 *   ca sweep  kof_ca_collect with the fake walk: a process row per process (antarc's words read), a region row per
 *             announced region, a module row per mapped file, ONE scan per distinct file, the engine's answers recorded
 *             against the row they are about, the memory anomaly API called from the walk's callback (M-1 on the W+X
 *             region, M-3 on the header the bytes carried), then assess: E-1 on the process record the database's rule
 *             names (a shell holding one socket on stdin, stdout and stderr)
 *
 * Why existing tests could not catch a fault here: the loop lived in kofscanner (kofscan_procs.c), which no unit test
 * links, so it was class (a) for every branch below the walk.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ca.h"
#include "ca_anom.h"
#include "aca.h"
#include "aproc.h"
#include "kofprocscan.h"
#include "kofproc.h"
#include "kofevt.h"

static int fails, checks;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		fails++;
		printf("  FAIL %s\n", what);
	}
}

/* ---- the fake walk: two processes; the second maps the same file as the first ------------------------- */

static char lib_path[256];
static const uint8_t elf_bytes[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 };

struct fw {
	struct kof_walk_api api;
	struct kof_walk_option o;
	int proc, item;
	struct kofa_proc ap[2];
	struct kofa_region rg[2];
};

static int fw_next_proc(void *self, struct kof_proc_build *b)
{
	struct fw *w = self;
	static const uint64_t ino[1] = { 7001 };

	if (w->proc >= 2)
		return 0;
	memset(b, 0, sizeof *b);
	memset(&w->ap[w->proc], 0, sizeof w->ap[0]);
	b->os = KOF_PLAT_LINUX;
	b->pid = 4242 + (uint32_t)w->proc;
	b->ppid = 1;
	b->start_time = 99;
	if (w->proc == 0) {
		/* The shape the database's process rule names: a shell on one socket. */
		b->exe = "/usr/bin/bash";
		b->comm = "bash";
		b->cmdline = "bash -i";
		b->fd0 = b->fd1 = b->fd2 = "socket:[7001]";
		b->n_fd = 3;            /* every descriptor the shell holds is the socket: the rule's whole shape */
		b->n_socket = 1;
		b->n_like_stdin = 3;
		b->flags = KOF_PROC_F_FDS_READ | KOF_PROC_F_EXE_ON_DISK;
		w->ap[0].fds_read = 1;
		w->ap[0].n_socket = 1;
		w->ap[0].sock_ino = ino;
		w->ap[0].n_sock_ino = 1;
	} else {
		b->exe = "/usr/bin/cat";
		b->comm = "cat";
		b->cmdline = "cat";
		w->ap[1].fds_read = 1;
	}
	w->ap[w->proc].pid = b->pid;
	b->plat = &w->ap[w->proc];
	w->proc++;
	w->item = 0;
	return 1;
}

static int fw_next_item(void *self, struct kof_walk_item *it)
{
	struct fw *w = self;
	int p = w->proc - 1;

	memset(it, 0, sizeof *it);
	if (p < 0)
		return 0;
	switch (w->item++) {
	case 0:
		if (!w->o.want_regions)
			return fw_next_item(self, it);
		memset(&w->rg[p], 0, sizeof w->rg[p]);
		w->rg[p].base = 0x10000;
		w->rg[p].size = 4096;
		w->rg[p].flags = KOFA_RGF_READ | KOFA_RGF_WRITE | KOFA_RGF_EXEC | KOFA_RGF_WX | KOFA_RGF_UNBACKED |
				 KOFA_RGF_VOLATILE | KOFA_RGF_ZERO_HEAVY;
		w->rg[p].path = "";
		it->kind = KOF_WALK_REGION;
		it->addr = 0x10000;
		it->len = 4096;
		it->label = "MEM_ANON";
		it->plat = &w->rg[p];
		return 1;
	case 1:
		it->kind = KOF_WALK_BYTES;
		it->addr = 0x10000;
		it->p = elf_bytes;
		it->len = sizeof elf_bytes;
		it->label = "MEM_ANON";
		return 1;
	case 2:
		it->kind = KOF_WALK_FILE;
		it->path = lib_path;
		return 1;
	default:
		return 0;
	}
}

static void fw_stats(void *self, uint64_t *procs, uint64_t *refused, uint64_t *regions, uint64_t *bytes)
{
	struct fw *w = self;

	*procs = (uint64_t)w->proc;
	*refused = 1;
	*regions = 2;
	*bytes = 128;
}

static size_t fw_describe(void *self, char *buf, size_t cap)
{
	(void)self;
	return (size_t)snprintf(buf, cap, "fake walk");
}

static void fw_close(void *self)
{
	free(self);
}

static int open_fail;

static struct kof_walk_api *fw_open(const struct kof_walk_option *o, int *err)
{
	struct fw *w;

	if (open_fail) {
		*err = 77;
		return NULL;
	}
	w = calloc(1, sizeof *w);
	w->o = *o;
	w->api.self = w;
	w->api.next_proc = fw_next_proc;
	w->api.next_item = fw_next_item;
	w->api.stats = fw_stats;
	w->api.describe = fw_describe;
	w->api.close = fw_close;
	*err = 0;
	return &w->api;
}

/* ---- the routine with counting callbacks --------------------------------------------------------- */

struct cnt {
	int procs, items, regions, after, objects, decline_bytes;
	char names[16][320];
	int n_names;
};

static int c_proc(void *u, const struct kof_proc_build *b)
{
	struct cnt *c = u;

	c->procs++;
	return b->plat != NULL;
}

static int c_item(void *u, const struct kof_walk_item *it, const char *name)
{
	struct cnt *c = u;

	c->items++;
	if (it->kind == KOF_WALK_REGION)
		c->regions++;
	if (it->kind == KOF_WALK_BYTES && c->decline_bytes)
		return 0;
	(void)name;
	return 1;
}

static void c_after(void *u, const struct kof_walk_item *it, int cached)
{
	struct cnt *c = u;

	(void)it;
	(void)cached;
	c->after++;
}

static int c_obj(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *u)
{
	struct cnt *c = u;

	(void)bytes;
	(void)len;
	(void)res;
	if (c->n_names < 16)
		snprintf(c->names[c->n_names++], sizeof c->names[0], "%s", name);
	c->objects++;
	return 0;
}

static int seen_name(const struct cnt *c, const char *n)
{
	int i;

	for (i = 0; i < c->n_names; i++)
		if (!strcmp(c->names[i], n))
			return 1;
	return 0;
}

static void case_routine(kof_scanner *sc)
{
	struct kof_scan_option opt;
	struct kof_procscan_req rq;
	struct kof_procscan_res res;
	struct cnt c;
	char bytes_name[64];

	printf("\nthe routine:\n");
	memset(&opt, 0, sizeof opt);
	memset(&rq, 0, sizeof rq);
	memset(&c, 0, sizeof c);
	rq.sc = sc;
	rq.opt = &opt;
	rq.open = fw_open;
	rq.walk.want_regions = 1;
	rq.cb.user = &c;
	rq.cb.on_proc = c_proc;
	rq.cb.on_item = c_item;
	rq.cb.after_item = c_after;
	rq.cb.on_object = c_obj;
	ok(kof_procscan_run(&rq, &res) == 0, "runs");
	ok(c.procs == 2 && c.items == 6 && c.regions == 2, "every process and every item reaches the callbacks");
	ok(c.after == 4, "after_item for the files and the bytes, not for the regions");
	ok(seen_name(&c, "pid:4242/bash") && seen_name(&c, "pid:4243/cat"), "the process records are scanned under pid:N/comm");
	snprintf(bytes_name, sizeof bytes_name, "pid:4242/bash//MEM_ANON@%016llx", 0x10000ull);
	ok(seen_name(&c, bytes_name), "the bytes are scanned under pid:N/comm//LABEL@addr");
	ok(res.procs == 2 && res.refused == 1 && res.regions == 2 && res.bytes == 128 && !strcmp(res.note, "fake walk"),
	   "the walk's stats and its note, taken before close");
	memset(&c, 0, sizeof c);
	c.decline_bytes = 1;
	rq.walk.want_regions = 0;
	ok(kof_procscan_run(&rq, &res) == 0 && c.regions == 0 && res.items_skipped == 2 && c.after == 2,
	   "without want_regions no region item; a declined item is counted and not scanned");
	open_fail = 1;
	ok(kof_procscan_run(&rq, &res) == -1 && res.err == 77, "a walk that cannot open: -1 and its error");
	open_fail = 0;
}

static void case_ca(kof_scanner *sc, const char *dir)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_scan_option opt;
	struct kof_ca_plan plan;
	struct kof_ca_collect_req cq;
	struct kof_ca_collect_res cres;
	struct kof_ca_assess_req aq;
	struct kof_ca_assess_res ares;
	uint32_t i, lib, e1 = 0, m1 = 0, m3 = 0, file_eres = 0;
	struct kof_ca_socket *s;
	char proc_root[300];

	printf("\nthe CA sweep:\n");
	memset(&opt, 0, sizeof opt);
	memset(&plan, 0, sizeof plan);
	plan.strategies = KOF_CA_S_PROC;
	s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", NULL);
	s->proto = KOF_CA_SK_TCP;
	s->inode = 7001;
	memset(&cq, 0, sizeof cq);
	cq.plan = &plan;
	snprintf(proc_root, sizeof proc_root, "%s/proc", dir);
	cq.roots.fs = dir;
	cq.roots.proc = proc_root;
	cq.roots.sys = dir;
	cq.m = m;
	cq.plat = kof_ca_platform_native();
	cq.eng.sc = sc;
	cq.eng.opt = &opt;
	cq.walk_open = fw_open;
	ok(kof_ca_collect(&cq, &cres) == 0 && (cres.ran & KOF_CA_S_PROC), "collect runs the sweep");
	ok(kof_ca_count(m, KOF_CA_E_PROCESS) == 2 && kof_ca_count(m, KOF_CA_E_REGION) == 2 && kof_ca_count(m, KOF_CA_E_MODULE) == 2,
	   "two process rows, two region rows, two module rows");
	ok(((const struct kof_ca_socket *)kof_ca_row(m, KOF_CA_E_SOCKET, 0))->proc == 0, "the socket's owner from antarc's inodes");
	ok(((const struct kof_ca_region *)kof_ca_row(m, KOF_CA_E_REGION, 0))->flags & KOF_CA_RG_HDR_EXEC,
	   "the ELF header the bytes carried is on the region row");
	/* RED before ca3: a flag CA has no word for (VOLATILE, ZERO_HEAVY) was dropped; why missed: (a) no field held it. */
	ok(((const struct kof_ca_region *)kof_ca_row(m, KOF_CA_E_REGION, 0))->plat_flags ==
		   (KOFA_RGF_READ | KOFA_RGF_WRITE | KOFA_RGF_EXEC | KOFA_RGF_WX | KOFA_RGF_UNBACKED | KOFA_RGF_VOLATILE |
		    KOFA_RGF_ZERO_HEAVY),
	   "the collector's whole region word is on the row");
	lib = kof_ca_file_find(m, lib_path);
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_ERESULT); i++) {
		const struct kof_ca_eres *e = kof_ca_row(m, KOF_CA_E_ERESULT, i);

		if (e->entity == KOF_CA_E_FILE && e->id == lib && e->depth == 0)
			file_eres++;
	}
	ok(lib != KOF_CA_NONE && file_eres == 1, "the file both processes map is scanned ONCE");
	ok(((const struct kof_ca_process *)kof_ca_row(m, KOF_CA_E_PROCESS, 0))->eres != KOF_CA_NONE,
	   "the process row points at the engine's answer for its record");
	ok(cres.mem_findings >= 4 && cres.refused == 1, "memory anomalies raised through the walk's callback; the refusal kept");
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_FINDING); i++) {
		const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, i);

		m1 += !strcmp(f->rule, "M-1");
		m3 += !strcmp(f->rule, "M-3");
	}
	ok(m1 == 2 && m3 == 2, "M-1 and M-3 on each process's region");
	aq.m = m;
	ok(kof_ca_assess(&aq, &ares) == 0, "assess");
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_FINDING); i++) {
		const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, i);
		const struct kof_ca_eres *e;

		if (strcmp(f->rule, "E-1"))
			continue;
		e = kof_ca_row(m, KOF_CA_E_ERESULT, f->id);
		if (e && e->entity == KOF_CA_E_PROCESS && e->id == 0)
			e1++;
	}
	/* The test database's process rule speaks through a NOTE (kof_debug), not a verdict or a mark: E-1 has
	 * nothing to read; the note is a row of its own (evidence), about the process record it came in. */
	ok(e1 == 0, "E-1 reads verdicts and marks; the process rule's note is not one");
	{
		uint32_t notes = 0;

		for (i = 0; i < kof_ca_count(m, KOF_CA_E_NOTE); i++) {
			const struct kof_ca_note *t = kof_ca_row(m, KOF_CA_E_NOTE, i);

			printf("  note:%u about %s:%u %s: %s = %llu\n", i, kof_ca_entity_name((enum kof_ca_entity)t->entity), t->id,
			       t->object, t->what, (unsigned long long)t->value);
			notes += t->entity == KOF_CA_E_PROCESS && t->id == 0;
		}
		/* RED before ca3: no note table. Why missed: (c) the test pinned the absence as the phase's limit, and its fake did
		 * not even have the rule's shape (4 descriptors, 3 of them the socket), so the rule never spoke. */
		ok(notes >= 1, "the process rule's note is a note row about process 0");
		{
			uint32_t no = 0;

			for (i = 0; i < kof_ca_count(m, KOF_CA_E_NOTE); i++)
				no += strstr(((const struct kof_ca_note *)kof_ca_row(m, KOF_CA_E_NOTE, i))->what, "answer=no") != NULL;
			/* Measured before the rule: 96 such rows for two regions with the test database's diagnoses. */
			ok(no == 0, "the engine's trace of a diagnose that answered no is not a note row");
		}
	}
	ok(ares.by_family[1] == 0 && ares.findings > 0, "assess does not judge the regions a second time");
	kof_ca_model_free(m);
}

/* ---- a PE carried in a PE's variable: the child's anomaly must reach the model and E-2 ----------------------------- */

static void w32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static void w16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

struct sec { const char *name; uint32_t rva, vsize, raw, rsize, chars; };

/* A PE32 image: MZ, PE header, optional header, the sections given; headers end at `hdr`. */
static void mk_pe32(uint8_t *b, uint32_t hdr, uint32_t image, const struct sec *s, uint16_t n)
{
	const uint32_t lf = 0x80, opt = lf + 24;
	uint16_t i;

	b[0] = 'M';
	b[1] = 'Z';
	w32(b + 0x3c, lf);
	memcpy(b + lf, "PE\0\0", 4);
	w16(b + lf + 4, 0x14c);
	w16(b + lf + 6, n);
	w16(b + lf + 20, 224);
	w16(b + lf + 22, 0x0102);
	w16(b + opt, 0x10b);
	w32(b + opt + 16, s[0].rva);          /* entry: the first section */
	w32(b + opt + 28, 0x400000);
	w32(b + opt + 32, 0x1000);
	w32(b + opt + 36, 0x200);
	w16(b + opt + 40, 4);
	w32(b + opt + 56, image);
	w32(b + opt + 60, hdr);
	w16(b + opt + 68, 3);
	w32(b + opt + 92, 16);
	for (i = 0; i < n; i++) {
		uint8_t *t = b + opt + 224 + 40u * i;

		memcpy(t, s[i].name, strlen(s[i].name));
		w32(t + 8, s[i].vsize);
		w32(t + 12, s[i].rva);
		w32(t + 16, s[i].rsize);
		w32(t + 20, s[i].raw);
		w32(t + 36, s[i].chars);
	}
}

/*
 * RED before ca3: the child (depth 1) was recorded with its anomaly word, but E-2 only read depth 0, and the word had no
 * names. Why the old tests missed it: (b) every engine answer in the CA tests was a top object; no test scanned a file
 * that opens into a child carrying an anomaly.
 */
static void case_child_anomaly(kof_scanner *sc, const char *dir)
{
	static uint8_t b[0x1800];
	static const struct sec host[2] = {
		{ ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020u },
		{ ".data", 0x2000, 0x1200, 0x600, 0x1200, 0xc0000040u },
	};
	static const struct sec inner[1] = {
		{ ".text", 0x1000, 0x200, 0x200, 0x200, 0xe0000020u },   /* written AND executed: SEC_WRITE_EXEC */
	};
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_scan_option opt;
	struct kof_ca_scan_req sq;
	struct kof_ca_scan_res sres;
	struct kof_ca_assess_req aq;
	struct kof_ca_assess_res ares;
	struct kof_ca_file *fr;
	char path[300];
	uint32_t f, i, child = KOF_CA_NONE, e2 = 0;
	FILE *o;

	printf("\na child's anomaly:\n");
	memset(b, 0, sizeof b);
	mk_pe32(b, 0x400, 0x4000, host, 2);
	b[0x400] = 0xc3;
	w32(b + 0x600, 0x400000u + 0x2000u + 0x10u);   /* a pointer in the host's data to the payload */
	mk_pe32(b + 0x610, 0x200, 0x2000, inner, 1);
	b[0x610 + 0x200] = 0xc3;
	snprintf(path, sizeof path, "%s/host.exe", dir);
	o = fopen(path, "wb");
	ok(o && fwrite(b, 1, sizeof b, o) == sizeof b && fclose(o) == 0, "the host is written");
	f = kof_ca_file_of(m, path, "t");
	fr = kof_ca_row_mut(m, KOF_CA_E_FILE, f);
	fr->flags |= KOF_CA_FF_EXISTS | KOF_CA_FF_MAGIC;
	memcpy(fr->magic, "MZ", 2);
	memset(&opt, 0, sizeof opt);
	memset(&sq, 0, sizeof sq);
	sq.m = m;
	sq.eng.sc = sc;
	sq.eng.opt = &opt;
	ok(kof_ca_scan_files(&sq, &sres) == 0 && sres.files == 1, "the host is scanned");
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_ERESULT); i++) {
		const struct kof_ca_eres *e = kof_ca_row(m, KOF_CA_E_ERESULT, i);

		printf("  eresult:%u depth %u kind %u %s [%s] broken %s\n", i, e->depth, e->entry_kind, e->object,
		       e->anomaly_names, e->broken_name);
		if (e->depth >= 1 && strstr(e->anomaly_names, "SEC_WRITE_EXEC"))
			child = i;
	}
	ok(child != KOF_CA_NONE, "the PE inside the PE is a row at depth 1, its anomaly by the engine's name");
	aq.m = m;
	ok(kof_ca_assess(&aq, &ares) == 0, "assess");
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_FINDING); i++) {
		const struct kof_ca_finding *fd = kof_ca_row(m, KOF_CA_E_FINDING, i);

		if (!strcmp(fd->rule, "E-2") && fd->entity == KOF_CA_E_ERESULT && fd->id == child)
			e2++;
	}
	ok(e2 == 1, "E-2 speaks for the child (it read depth 0 only)");
	unlink(path);
	kof_ca_model_free(m);

	/* Two levels: the host carries a PE that carries the W+X PE. The anomaly is reported at depth 2, by its depth. */
	{
		static const struct sec mid[2] = {
			{ ".text", 0x1000, 0x200, 0x200, 0x200, 0x60000020u },
			{ ".data", 0x2000, 0x800, 0x400, 0x800, 0xc0000040u },
		};
		uint8_t *md = b + 0x610;
		uint32_t deep = 0;

		memset(md, 0, 0xc00);
		mk_pe32(md, 0x200, 0x3000, mid, 2);
		md[0x200] = 0xc3;
		w32(md + 0x400, 0x400000u + 0x2000u + 0x10u);
		mk_pe32(md + 0x410, 0x200, 0x2000, inner, 1);
		md[0x410 + 0x200] = 0xc3;
		m = kof_ca_model_new(NULL, NULL);
		o = fopen(path, "wb");
		ok(o && fwrite(b, 1, sizeof b, o) == sizeof b && fclose(o) == 0, "the two-level host is written");
		f = kof_ca_file_of(m, path, "t");
		fr = kof_ca_row_mut(m, KOF_CA_E_FILE, f);
		fr->flags |= KOF_CA_FF_EXISTS | KOF_CA_FF_MAGIC;
		memcpy(fr->magic, "MZ", 2);
		sq.m = m;
		ok(kof_ca_scan_files(&sq, &sres) == 0, "scanned");
		for (i = 0; i < kof_ca_count(m, KOF_CA_E_ERESULT); i++) {
			const struct kof_ca_eres *e = kof_ca_row(m, KOF_CA_E_ERESULT, i);

			printf("  eres:%u depth %u %s [%s]\n", i, e->depth, e->object, e->anomaly_names);
			deep += e->depth == 2 && strstr(e->anomaly_names, "SEC_WRITE_EXEC") != NULL;
		}
		ok(deep == 1, "the PE two levels down is a row at depth 2");
		unlink(path);
		kof_ca_model_free(m);
		memset(b + 0x610, 0, 0xc00);
	}

	/* A script carried in the same way: a child with no verdict and no anomaly, whose engine facts are its
	 * obfuscation scores. RED before ca3: such a child was not a row at all. */
	m = kof_ca_model_new(NULL, NULL);
	memset(b + 0x610, 0, 0x400);
	memcpy(b + 0x610, "#!/bin/sh\nx=$(echo aGk= | base64 -d); eval \"$x\"\n", 49);
	o = fopen(path, "wb");
	ok(o && fwrite(b, 1, sizeof b, o) == sizeof b && fclose(o) == 0, "the host with a script is written");
	f = kof_ca_file_of(m, path, "t");
	fr = kof_ca_row_mut(m, KOF_CA_E_FILE, f);
	fr->flags |= KOF_CA_FF_EXISTS | KOF_CA_FF_MAGIC;
	memcpy(fr->magic, "MZ", 2);
	sq.m = m;
	ok(kof_ca_scan_files(&sq, &sres) == 0, "scanned");
	child = KOF_CA_NONE;
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_ERESULT); i++) {
		const struct kof_ca_eres *e = kof_ca_row(m, KOF_CA_E_ERESULT, i);

		printf("  eres:%u depth %u kind %u %s obf %u status %u\n", i, e->depth, e->entry_kind, e->object, e->obf_n,
		       e->obf_status);
		if (e->depth >= 1 && e->obf_n && !e->anomalies && !e->verdict[0])
			child = i;
	}
	ok(child != KOF_CA_NONE && kof_ca_count(m, KOF_CA_E_OBF) >= 1 &&
		   ((const struct kof_ca_obf *)kof_ca_row(m, KOF_CA_E_OBF, 0))->eres == child,
	   "the script child is a row, with its obfuscation rows pointing at it");
	unlink(path);
	kof_ca_model_free(m);
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/test/databases-sigs";
	char dir[] = "build/kof_ca_procscan_XXXXXX";
	kof_engine *eng;
	kof_scanner *sc;
	FILE *f;

	eng = keng_open(db);
	if (!eng) {
		printf("ca_procscan: cannot open %s\n", db);
		return 2;
	}
	sc = kscan_new(eng);
	if (!sc || !mkdtemp(dir)) {
		keng_close(eng);
		return 2;
	}
	snprintf(lib_path, sizeof lib_path, "%s/lib.so", dir);
	f = fopen(lib_path, "w");
	if (f) {
		fputs("plain bytes", f);
		fclose(f);
	}
	case_routine(sc);
	case_ca(sc, dir);
	case_child_anomaly(sc, dir);
	unlink(lib_path);
	rmdir(dir);
	kscan_free(sc);
	keng_close(eng);
	printf("\nca_procscan: %d/%d checks passed\n", checks - fails, checks);
	return fails ? 1 : 0;
}
