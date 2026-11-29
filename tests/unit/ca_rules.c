/*
 * ca_rules - the anomaly APIs of CA (libkoforbit/ca/ca_anom.h) on hand-built rows: every rule fires on the row
 * built to break it, with its class and the evidence fields it cites, and stays silent on the twin built one
 * step on the other side of its boundary (the threshold, the sibling share, the flag, the package).
 *
 * Why the rest of the suite could not catch a wrong rule: no test before CA phase 1 built a model at all, so
 * every line of these rules was class (a) "never executed". The twins are the boundary inputs (b); every
 * assertion checks the finding's rule, row, class and evidence, not "no crash" (c).
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camodel.h"
#include "ca_anom.h"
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

#define NS 1000000000LL
#define NOW (1800000000LL * NS)

/* How many findings of `rule` are about (ent, id); with *cls the class of the last. */
static uint32_t fired(const struct kof_ca_model *m, const char *rule, uint8_t ent, uint32_t id, uint8_t *cls)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_FINDING), c = 0;

	for (i = 0; i < n; i++) {
		const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, i);

		if (!strcmp(f->rule, rule) && f->entity == ent && f->id == id) {
			c++;
			if (cls)
				*cls = f->cls;
		}
	}
	return c;
}

/* The finding cites (ent, id, field) among its evidence. */
static int cites(const struct kof_ca_model *m, const char *rule, uint8_t ent, uint32_t id, uint8_t e2, uint32_t i2,
		 const char *field)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_FINDING), k;

	for (i = 0; i < n; i++) {
		const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, i);
		const struct kof_ca_ev *ev = kof_ca_finding_ev(m, f);

		if (strcmp(f->rule, rule) || f->entity != ent || f->id != id)
			continue;
		for (k = 0; ev && k < f->ev_n; k++)
			if (ev[k].entity == e2 && ev[k].id == i2 && !strcmp(ev[k].field, field))
				return 1;
	}
	return 0;
}

static uint32_t total(const struct kof_ca_model *m, const char *rule)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_FINDING), c = 0;

	for (i = 0; i < n; i++)
		c += !strcmp(((const struct kof_ca_finding *)kof_ca_row(m, KOF_CA_E_FINDING, i))->rule, rule);
	return c;
}

static struct kof_ca_model *model(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_ca_host *h = kof_ca_add(m, KOF_CA_E_HOST, "t", NULL);

	h->platform = KOF_PLAT_LINUX;
	h->collected_ns = NOW;
	h->install_ns = NOW - 1000LL * NS * 86400;
	return m;
}

static uint32_t pkg(struct kof_ca_model *m)
{
	uint32_t id;
	struct kof_ca_package *p = kof_ca_add(m, KOF_CA_E_PACKAGE, "t", &id);

	p->name = "coreutils";
	return id;
}

/* A file row with metadata, as a collector leaves it. */
static uint32_t file(struct kof_ca_model *m, const char *path, uint32_t mode, uint32_t uid, uint32_t package,
		     uint32_t parent)
{
	uint32_t id = kof_ca_file_of(m, path, "t");
	struct kof_ca_file *f = kof_ca_row_mut(m, KOF_CA_E_FILE, id);

	f->flags |= KOF_CA_FF_EXISTS | KOF_CA_FF_TRIED | KOF_CA_FF_INVENTORY;
	if ((mode & 0170000) == 0040000)
		f->flags |= KOF_CA_FF_DIR;
	f->mode = mode;
	f->uid = uid;
	f->package = package;
	f->parent = parent;
	f->attr_kind = KOF_CA_ATTR_LINUX_IFLAGS;
	f->mtime_ns = f->ctime_ns = f->atime_ns = NOW - 10 * NS + 123;
	f->btime_ns = NOW - 10 * NS + 100;
	f->flags |= KOF_CA_FF_BTIME;
	f->ino = 1000;
	return id;
}

static void set_elf(struct kof_ca_model *m, uint32_t id)
{
	struct kof_ca_file *f = kof_ca_row_mut(m, KOF_CA_E_FILE, id);

	memcpy(f->magic, "\x7f" "ELF", 4);
	f->flags |= KOF_CA_FF_MAGIC;
}

static uint32_t proc(struct kof_ca_model *m, uint32_t pid, const char *exe, const char *comm, const char *cmd)
{
	uint32_t id;
	struct kof_ca_process *p = kof_ca_add(m, KOF_CA_E_PROCESS, "t", &id);

	p->source = KOF_CA_SRC_PROCFS;
	p->platform = KOF_PLAT_LINUX;
	p->pid = pid;
	p->ppid = 1;
	p->start_time = 1000 + pid;
	p->exe = exe;
	p->comm = comm;
	p->cmdline = cmd;
	p->exe_file = exe[0] ? kof_ca_file_find(m, exe) : KOF_CA_NONE;
	return id;
}

/* ---- process ------------------------------------------------------------------------------------ */

static void case_process(void)
{
	struct kof_ca_model *m = model();
	struct kof_ca_anom_req rq = { m };
	uint32_t P = pkg(m), root, bin, tmp, sshd, sshd2, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, lib, par;
	uint8_t cls = 0;
	struct kof_ca_process *pp;

	printf("\nprocess rules:\n");
	root = file(m, "/", 040755, 0, KOF_CA_NONE, KOF_CA_NONE);
	bin = file(m, "/usr", 040755, 0, P, root);
	bin = file(m, "/usr/sbin", 040755, 0, P, bin);
	tmp = file(m, "/tmp", 041777, 0, KOF_CA_NONE, root);
	sshd = file(m, "/usr/sbin/sshd", 0100755, 0, P, bin);
	sshd2 = file(m, "/tmp/sshd", 0100755, 1000, KOF_CA_NONE, tmp);
	(void)file(m, "/tmp/sshdx", 0100755, 0, KOF_CA_NONE, tmp);
	lib = file(m, "/tmp/libx.so", 0100644, 1000, KOF_CA_NONE, tmp);
	set_elf(m, lib);
	(void)sshd;

	p1 = proc(m, 100, "/usr/sbin/sshd", "sshd", "/usr/sbin/sshd -D");
	p2 = proc(m, 101, "/tmp/x", "x", "x");
	pp = kof_ca_row_mut(m, KOF_CA_E_PROCESS, p2);
	pp->flags = KOF_CA_PF_EXE_GONE;                              /* deleted, nothing has its name: P-1 */
	p3 = proc(m, 102, "/usr/bin/y", "y", "y");
	pp = kof_ca_row_mut(m, KOF_CA_E_PROCESS, p3);
	pp->flags = KOF_CA_PF_EXE_GONE | KOF_CA_PF_EXE_ON_DISK;      /* replaced by an upgrade: no P-1 */
	p4 = proc(m, 103, "/memfd:a (deleted)", "a", "a");
	kof_ca_row_mut(m, KOF_CA_E_PROCESS, p4);
	((struct kof_ca_process *)kof_ca_row_mut(m, KOF_CA_E_PROCESS, p4))->flags = KOF_CA_PF_EXE_MEMFD;
	p5 = proc(m, 104, "/usr/sbin/sshd", "[kworker/0:1]", "[kworker/0:1]");   /* P-3k */
	p6 = proc(m, 105, "/usr/sbin/sshd", "httpd", "/usr/sbin/sshd -D");       /* P-3 */
	p7 = proc(m, 106, "/usr/bin/python3", "myscript.py", "python3 /opt/myscript.py");   /* script: no P-3 */
	p8 = proc(m, 107, "/tmp/sshd", "sshd", "/tmp/sshd");                     /* P-4 (distance 0), P-2 (root, uid 1000 file) */
	p9 = proc(m, 108, "/tmp/sshdx", "sshdx", "/tmp/sshdx");                  /* P-4 distance 1, root-owned file in sticky dir: no P-2 */
	p10 = proc(m, 109, "/usr/sbin/sshd", "sshd", "sshd");
	pp = kof_ca_row_mut(m, KOF_CA_E_PROCESS, p10);
	pp->tracer_pid = 4242;                                       /* P-7: tracer is not the parent */
	pp->env = "PATH=/usr/bin:/bin\nLD_PRELOAD=/tmp/libx.so";     /* P-6 */
	p11 = proc(m, 110, "/usr/sbin/sshd", "sshd", "sshd");
	pp = kof_ca_row_mut(m, KOF_CA_E_PROCESS, p11);
	pp->tracer_pid = 1;                                          /* traced by its parent: no P-7 */
	par = proc(m, 111, "/usr/sbin/sshd", "sshd", "sshd");
	pp = kof_ca_row_mut(m, KOF_CA_E_PROCESS, par);
	pp->start_time = 999999;                                     /* a parent younger than its child */
	pp = kof_ca_row_mut(m, KOF_CA_E_PROCESS, p1);
	pp->ppid = 111;
	pp->parent = par;                                            /* P-5 on p1 */
	{
		uint32_t q1 = proc(m, 120, "/usr/sbin/sshd", "sshd", "[kworker/0:1]");   /* argv claims a kernel thread */
		uint32_t q2 = proc(m, 121, "/usr/sbin/sshd", "sshx", "/usr/sbin/sshd");   /* one letter off: P-3 */
		uint32_t q3, short4 = file(m, "/tmp/sshe", 0100755, 0, KOF_CA_NONE, tmp);

		(void)short4;
		q3 = proc(m, 122, "/tmp/sshe", "sshe", "/tmp/sshe");                       /* 4 bytes, 1 edit: not P-4 */
		kof_ca_anom_process(&rq);
		ok(fired(m, "P-3k", KOF_CA_E_PROCESS, q1, NULL) >= 1, "P-3k: a bracketed command line with an executable");
		ok(fired(m, "P-3", KOF_CA_E_PROCESS, q2, NULL) >= 1, "P-3: a name one letter off is not the executable's");
		ok(fired(m, "P-4", KOF_CA_E_PROCESS, q3, NULL) == 0, "P-4: a 4-byte name one edit away is not a look-alike");
		while (kof_ca_count(m, KOF_CA_E_FINDING))
			m->t[KOF_CA_E_FINDING].n--;
	}
	{
		uint32_t hid = proc(m, 4444, "", "evil", "");

		((struct kof_ca_process *)kof_ca_row_mut(m, KOF_CA_E_PROCESS, hid))->source = KOF_CA_SRC_PROC_PROBE;
		kof_ca_anom_process(&rq);
		ok(fired(m, "P-12", KOF_CA_E_PROCESS, hid, &cls) == 1 && cls == 1, "P-12: a process only the pid probe saw, class 1");
		ok(cites(m, "P-12", KOF_CA_E_PROCESS, hid, KOF_CA_E_PROCESS, hid, "source"), "P-12 cites the row's source");
	}
	ok(fired(m, "P-1", KOF_CA_E_PROCESS, p2, &cls) == 1 && cls == 1, "P-1: deleted executable nothing replaced, class 1");
	ok(cites(m, "P-1", KOF_CA_E_PROCESS, p2, KOF_CA_E_PROCESS, p2, "flags"), "P-1 cites flags");
	ok(fired(m, "P-1", KOF_CA_E_PROCESS, p3, NULL) == 0, "P-1 silent when a file took the name (an upgrade)");
	ok(fired(m, "P-1m", KOF_CA_E_PROCESS, p4, &cls) == 1 && cls == 1, "P-1m: memfd executable");
	ok(fired(m, "P-3k", KOF_CA_E_PROCESS, p5, &cls) == 1 && cls == 1, "P-3k: [kworker] with an executable");
	ok(fired(m, "P-3", KOF_CA_E_PROCESS, p6, &cls) == 1 && cls == 2, "P-3: comm is none of the executable's names, class 2");
	ok(fired(m, "P-3", KOF_CA_E_PROCESS, p7, NULL) == 0, "P-3 silent for a script named after itself");
	ok(fired(m, "P-3", KOF_CA_E_PROCESS, p1, NULL) == 0, "P-3 silent when comm is the executable's name");
	ok(fired(m, "P-4", KOF_CA_E_PROCESS, p8, &cls) == 1 && cls == 3, "P-4: same name as a packaged program, another path");
	ok(cites(m, "P-4", KOF_CA_E_PROCESS, p8, KOF_CA_E_FILE, sshd, "path"), "P-4 cites the packaged file");
	ok(fired(m, "P-4", KOF_CA_E_PROCESS, p9, NULL) == 1, "P-4: one edit from a packaged name");
	ok(fired(m, "P-4", KOF_CA_E_PROCESS, p1, NULL) == 0, "P-4 silent for the packaged program itself");
	ok(fired(m, "P-2", KOF_CA_E_PROCESS, p8, &cls) == 1 && cls == 1, "P-2: root runs a file uid 1000 may write");
	ok(cites(m, "P-2", KOF_CA_E_PROCESS, p8, KOF_CA_E_FILE, sshd2, "mode"), "P-2 cites the file's mode");
	ok(fired(m, "P-2", KOF_CA_E_PROCESS, p9, NULL) == 0, "P-2 silent: root's file in a sticky directory");
	ok(fired(m, "P-7", KOF_CA_E_PROCESS, p10, &cls) == 1 && cls == 3, "P-7: traced by a non-parent");
	ok(fired(m, "P-7", KOF_CA_E_PROCESS, p11, NULL) == 0, "P-7 silent when the tracer is the parent");
	ok(fired(m, "P-6", KOF_CA_E_PROCESS, p10, &cls) == 1 && cls == 3, "P-6: the environment points at an unowned ELF");
	ok(cites(m, "P-6", KOF_CA_E_PROCESS, p10, KOF_CA_E_FILE, lib, "path"), "P-6 cites the library");
	ok(fired(m, "P-6", KOF_CA_E_PROCESS, p11, NULL) == 0, "P-6 silent without such a variable");
	ok(fired(m, "P-5", KOF_CA_E_PROCESS, p1, &cls) == 1 && cls == 1, "P-5: a parent younger than its child");
	ok(fired(m, "P-5", KOF_CA_E_PROCESS, p8, NULL) == 0, "P-5 silent without a resolved parent");
	kof_ca_model_free(m);
}

/* ---- memory and threads ------------------------------------------------------------------------- */

static uint32_t region(struct kof_ca_model *m, uint32_t proc_id, uint64_t base, uint32_t flags)
{
	uint32_t id;
	struct kof_ca_region *g = kof_ca_add(m, KOF_CA_E_REGION, "t", &id);

	g->proc = proc_id;
	g->base = base;
	g->size = 4096;
	g->flags = flags;
	g->path = "/x";
	return id;
}

static void case_memory(void)
{
	struct kof_ca_model *m = model();
	struct kof_ca_anom_req tr = { m };
	uint32_t p = proc(m, 50, "/usr/bin/node", "node", "node"), r[10], i;
	uint8_t cls = 0;
	static const char *const want[10] = { "M-4", "M-5", "M-5", "M-D1", "M-3", "M-3", "M-1", "M-2", "M-2", "" };

	printf("\nmemory and thread rules:\n");
	r[0] = region(m, p, 0x1000, KOF_CA_RG_EXEC | KOF_CA_RG_DIRTY_CODE | KOF_CA_RG_IMAGE);
	r[1] = region(m, p, 0x2000, KOF_CA_RG_EXEC | KOF_CA_RG_DELETED);
	r[2] = region(m, p, 0x3000, KOF_CA_RG_EXEC | KOF_CA_RG_MEMFD);
	r[3] = region(m, p, 0x4000, KOF_CA_RG_UNLINKED | KOF_CA_RG_IMAGE);
	r[4] = region(m, p, 0x5000, KOF_CA_RG_HDR_EXEC);
	r[5] = region(m, p, 0x6000, KOF_CA_RG_PE);
	r[6] = region(m, p, 0x7000, KOF_CA_RG_EXEC | KOF_CA_RG_WRITE | KOF_CA_RG_WX);
	r[7] = region(m, p, 0x8000, KOF_CA_RG_EXEC | KOF_CA_RG_UNBACKED | KOF_CA_RG_THREAD);
	r[8] = region(m, p, 0x9000, KOF_CA_RG_DATA_EXEC);
	r[9] = region(m, p, 0xa000, KOF_CA_RG_EXEC | KOF_CA_RG_IMAGE | KOF_CA_RG_HDR_EXEC);   /* an image's own header */
	for (i = 0; i < 10; i++) {
		struct kof_ca_region_anom_req rq = { m, r[i] };

		kof_ca_anom_region(&rq);
	}
	for (i = 0; i < 9; i++) {
		char what[96];

		snprintf(what, sizeof what, "%s fires on region %u", want[i], i);
		ok(fired(m, want[i], KOF_CA_E_REGION, r[i], NULL) == 1, what);
	}
	ok(fired(m, "M-4", KOF_CA_E_REGION, r[0], &cls) == 1 && cls == 1, "M-4 is class 1");
	ok(fired(m, "M-3", KOF_CA_E_REGION, r[4], &cls) == 1 && cls == 2, "M-3 is class 2");
	ok(fired(m, "M-1", KOF_CA_E_REGION, r[6], &cls) == 1 && cls == 3, "M-1 is class 3");
	ok(kof_ca_count(m, KOF_CA_E_FINDING) == 9, "an image's own header raises nothing (9 findings, one per region)");
	{
		const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, 6);

		ok(f && !strcmp(f->rule, "M-1") && f->prevalence == 1, "M-1 counts the processes of the same program with W+X");
	}
	kof_ca_anom_thread(&tr);
	ok(fired(m, "T-1", KOF_CA_E_REGION, r[7], &cls) == 1 && cls == 1, "T-1: a thread starts in unbacked memory");
	ok(total(m, "T-1") == 1, "T-1 only there");
	{
		uint32_t tid;
		struct kof_ca_thread *t = kof_ca_add(m, KOF_CA_E_THREAD, "t", &tid);

		t->proc = p;
		t->flags = KOF_CA_TF_UNBACKED_START;
		kof_ca_anom_thread(&tr);
		ok(fired(m, "T-1", KOF_CA_E_THREAD, tid, NULL) == 1, "T-1 from a thread row's own flag");
	}
	kof_ca_model_free(m);
}

/* ---- files, attributes, time -------------------------------------------------------------------- */

static void case_files(void)
{
	struct kof_ca_model *m = model();
	struct kof_ca_anom_req rq = { m };
	uint32_t P = pkg(m), root, dir, d2, d3, i, rtl, nbsp, plain, jpg, suid, imm, hid, ww, wexe, nb;
	uint8_t cls = 0;
	struct kof_ca_file *f;
	char p[64];

	printf("\nfile and attribute rules:\n");
	root = file(m, "/", 040755, 0, KOF_CA_NONE, KOF_CA_NONE);
	dir = file(m, "/srv", 040755, 0, KOF_CA_NONE, root);
	/* Six .jpg of pictures and one executable: F-2. */
	for (i = 0; i < 6; i++) {
		uint32_t id;

		snprintf(p, sizeof p, "/srv/pic%u.jpg", i);
		id = file(m, p, 0100644, 0, KOF_CA_NONE, dir);
		f = kof_ca_row_mut(m, KOF_CA_E_FILE, id);
		memcpy(f->magic, "\xff\xd8\xff", 3);
		f->flags |= KOF_CA_FF_MAGIC;
	}
	jpg = file(m, "/srv/holiday.jpg", 0100644, 0, KOF_CA_NONE, dir);
	set_elf(m, jpg);
	rtl = file(m, "/srv/report\xe2\x80\xae" "fdp.exe", 0100644, 0, KOF_CA_NONE, dir);
	nbsp = file(m, "/srv/update\xc2\xa0.sh", 0100644, 0, KOF_CA_NONE, dir);
	plain = file(m, "/srv/update.sh", 0100644, 0, KOF_CA_NONE, dir);
	suid = file(m, "/srv/helper", 0104755, 0, KOF_CA_NONE, dir);
	imm = file(m, "/srv/keep", 0100644, 0, KOF_CA_NONE, dir);
	f = kof_ca_row_mut(m, KOF_CA_E_FILE, imm);
	f->attr = 0x10;   /* FS_IMMUTABLE_FL */
	f->flags |= KOF_CA_FF_ATTR;
	hid = file(m, "/srv/.cache-x", 0100755, 0, KOF_CA_NONE, dir);
	set_elf(m, hid);
	d2 = file(m, "/var", 040755, 0, P, root);
	ww = file(m, "/var/drop", 040777, 0, KOF_CA_NONE, d2);
	wexe = file(m, "/var/drop/run", 0100755, 1000, KOF_CA_NONE, ww);
	set_elf(m, wexe);
	nb = file(m, "/usr/bin/ok", 0104755, 0, P, d2);   /* a packaged set-uid program: no F-5 */
	{
		uint32_t gw = file(m, "/var/grp", 040775, 0, KOF_CA_NONE, d2), gexe = file(m, "/var/grp/run", 0100755, 0, KOF_CA_NONE, gw);

		set_elf(m, gexe);
	}
	kof_ca_anom_file(&rq);
	ok(fired(m, "F-2", KOF_CA_E_FILE, jpg, &cls) == 1 && cls == 3, "F-2: an ELF among this host's .jpg files");
	ok(total(m, "F-2") == 1, "F-2 not on the pictures");
	ok(fired(m, "F-3", KOF_CA_E_FILE, rtl, &cls) == 1 && cls == 2, "F-3: right-to-left override in a name");
	ok(fired(m, "F-3", KOF_CA_E_FILE, nbsp, NULL) == 1, "F-3: a no-break space");
	ok(fired(m, "X-8", KOF_CA_E_FILE, nbsp, &cls) == 1 && cls == 2, "X-8: 'update\\u00a0.sh' beside 'update.sh'");
	ok(cites(m, "X-8", KOF_CA_E_FILE, nbsp, KOF_CA_E_FILE, plain, "path"), "X-8 cites the twin");
	ok(fired(m, "F-3", KOF_CA_E_FILE, plain, NULL) == 0, "F-3 silent on a plain name");
	ok(fired(m, "F-5", KOF_CA_E_FILE, suid, &cls) == 1 && cls == 3, "F-5: set-uid program no package owns");
	ok(fired(m, "F-5", KOF_CA_E_FILE, nb, NULL) == 0, "F-5 silent on a packaged set-uid program");
	ok(fired(m, "A-H7", KOF_CA_E_FILE, imm, NULL) == 1, "A-H7: immutable file no package owns");
	ok(fired(m, "A-H1", KOF_CA_E_FILE, hid, NULL) == 1, "A-H1: a hidden ELF");
	ok(fired(m, "A-H1", KOF_CA_E_FILE, jpg, NULL) == 0, "A-H1 silent on a visible one");
	ok(fired(m, "F-1", KOF_CA_E_FILE, wexe, NULL) == 1, "F-1: an unowned ELF in a world-writable directory");
	ok(fired(m, "F-1", KOF_CA_E_FILE, hid, NULL) == 0, "F-1 silent in a 755 directory");
	ok(fired(m, "F-1", KOF_CA_E_FILE, kof_ca_file_find(m, "/var/grp/run"), NULL) == 0, "F-1 silent in a group-writable (775) directory");
	/* Windows attributes: A-H2 among siblings without them. */
	d3 = file(m, "C:\\Users\\a\\x", 040755, 0, KOF_CA_NONE, root);
	for (i = 0; i < 6; i++) {
		uint32_t id;

		snprintf(p, sizeof p, "C:\\Users\\a\\x\\doc%u.txt", i);
		id = file(m, p, 0100644, 0, KOF_CA_NONE, d3);
		f = kof_ca_row_mut(m, KOF_CA_E_FILE, id);
		f->attr_kind = KOF_CA_ATTR_WIN;
		f->attr = 0x20;
	}
	{
		uint32_t hs = file(m, "C:\\Users\\a\\x\\svc.exe", 0100644, 0, KOF_CA_NONE, d3), hs2;

		f = kof_ca_row_mut(m, KOF_CA_E_FILE, hs);
		f->attr_kind = KOF_CA_ATTR_WIN;
		f->attr = 0x26;   /* Hidden | System | Archive, as filedata_1 wrote it */
		set_elf(m, hs);
		memcpy(((struct kof_ca_file *)kof_ca_row_mut(m, KOF_CA_E_FILE, hs))->magic, "MZ", 2);
		hs2 = file(m, "C:\\Users\\a\\x\\h.txt", 0100644, 0, KOF_CA_NONE, d3);
		f = kof_ca_row_mut(m, KOF_CA_E_FILE, hs2);
		f->attr_kind = KOF_CA_ATTR_WIN;
		f->attr = 0x02;   /* Hidden only */
		kof_ca_anom_file(&rq);
		ok(fired(m, "A-H2", KOF_CA_E_FILE, hs, &cls) == 1 && cls == 3, "A-H2: Hidden+System among plain siblings");
		ok(fired(m, "A-H2", KOF_CA_E_FILE, hs2, NULL) == 0, "A-H2 silent on Hidden alone");
		ok(fired(m, "A-H1", KOF_CA_E_FILE, hs, NULL) >= 1, "A-H1: a hidden MZ on Windows");
	}
	kof_ca_model_free(m);
}

static void case_time(void)
{
	struct kof_ca_model *m = model();
	struct kof_ca_anom_req rq = { m };
	uint32_t root, dir, i, fut, stomp, frac, old, newest;
	uint8_t cls = 0;
	struct kof_ca_file *f;
	char p[64];

	printf("\ntimestamp rules:\n");
	root = file(m, "/", 040755, 0, KOF_CA_NONE, KOF_CA_NONE);
	dir = file(m, "/opt", 040755, 0, KOF_CA_NONE, root);
	for (i = 0; i < 6; i++) {
		uint32_t id;

		snprintf(p, sizeof p, "/opt/f%u", i);
		id = file(m, p, 0100644, 0, KOF_CA_NONE, dir);
		f = kof_ca_row_mut(m, KOF_CA_E_FILE, id);
		f->ino = 100 + i;
	}
	fut = file(m, "/opt/fut", 0100644, 0, KOF_CA_NONE, dir);
	f = kof_ca_row_mut(m, KOF_CA_E_FILE, fut);
	f->mtime_ns = NOW + 3600 * NS + 7;             /* touch -d in the future: mtime past ctime and past now */
	stomp = file(m, "/opt/stomp", 0100644, 0, KOF_CA_NONE, dir);
	f = kof_ca_row_mut(m, KOF_CA_E_FILE, stomp);
	f->mtime_ns = NOW - 400LL * 86400 * NS + 7;    /* shown a year back, born now */
	frac = file(m, "/opt/frac", 0100644, 0, KOF_CA_NONE, dir);
	f = kof_ca_row_mut(m, KOF_CA_E_FILE, frac);
	f->mtime_ns = NOW - 20 * NS;                   /* whole second among fractions */
	f->btime_ns = NOW - 30 * NS;
	old = file(m, "/opt/old", 0100644, 0, KOF_CA_NONE, dir);
	f = kof_ca_row_mut(m, KOF_CA_E_FILE, old);
	f->ctime_ns = NOW - 2000LL * 86400 * NS + 7;   /* status change before the install */
	f->mtime_ns = f->ctime_ns;
	f->btime_ns = f->ctime_ns;
	kof_ca_anom_time(&rq);
	ok(fired(m, "TS-3", KOF_CA_E_FILE, fut, &cls) == 1 && cls == 1, "TS-3: a time after the collection");
	ok(fired(m, "TS-1", KOF_CA_E_FILE, fut, &cls) == 1 && cls == 1, "TS-1: mtime after ctime");
	ok(fired(m, "TS-2", KOF_CA_E_FILE, stomp, &cls) == 1 && cls == 2, "TS-2: born after its shown mtime, siblings are not");
	ok(cites(m, "TS-2", KOF_CA_E_FILE, stomp, KOF_CA_E_FILE, stomp, "btime_ns"), "TS-2 cites btime");
	ok(fired(m, "TS-5", KOF_CA_E_FILE, frac, &cls) == 1 && cls == 3, "TS-5: whole second among sub-second siblings");
	ok(fired(m, "TS-4", KOF_CA_E_FILE, old, &cls) == 1 && cls == 2, "TS-4: ctime before the install");
	ok(fired(m, "TS-1", KOF_CA_E_FILE, stomp, NULL) == 0 && fired(m, "TS-3", KOF_CA_E_FILE, stomp, NULL) == 0,
	   "TS-1 / TS-3 silent on an ordinary past time");
	ok(fired(m, "TS-5", KOF_CA_E_FILE, stomp, NULL) == 0, "TS-5 silent on a time with a fraction");
	kof_ca_model_free(m);

	/* TS-2 boundary: when most siblings are alike (an extracted archive), the file is not out of line. */
	m = model();
	rq.m = m;
	root = file(m, "/", 040755, 0, KOF_CA_NONE, KOF_CA_NONE);
	dir = file(m, "/x", 040755, 0, KOF_CA_NONE, root);
	for (i = 0; i < 7; i++) {
		uint32_t id;

		snprintf(p, sizeof p, "/x/a%u", i);
		id = file(m, p, 0100644, 0, KOF_CA_NONE, dir);
		f = kof_ca_row_mut(m, KOF_CA_E_FILE, id);
		f->mtime_ns = NOW - 500LL * 86400 * NS;
	}
	kof_ca_anom_time(&rq);
	ok(total(m, "TS-2") == 0, "TS-2 silent when the whole directory was unpacked with old times");
	kof_ca_model_free(m);

	/* TS-6: no birth time; the newest inode shows an mtime below its siblings' median. */
	m = model();
	rq.m = m;
	root = file(m, "/", 040755, 0, KOF_CA_NONE, KOF_CA_NONE);
	dir = file(m, "/y", 040755, 0, KOF_CA_NONE, root);
	for (i = 0; i < 6; i++) {
		uint32_t id;

		snprintf(p, sizeof p, "/y/b%u", i);
		id = file(m, p, 0100644, 0, KOF_CA_NONE, dir);
		f = kof_ca_row_mut(m, KOF_CA_E_FILE, id);
		f->flags &= ~(uint32_t)KOF_CA_FF_BTIME;
		f->ino = 10 + i;
		f->mtime_ns = f->ctime_ns = NOW - (100 - (int64_t)i) * 86400 * NS;
	}
	{
		uint32_t mid = file(m, "/y/w", 0100644, 0, KOF_CA_NONE, dir);

		f = kof_ca_row_mut(m, KOF_CA_E_FILE, mid);
		f->flags &= ~(uint32_t)KOF_CA_FF_BTIME;
		f->ino = 5;                                 /* an OLD inode with the same times: not TS-6 */
		f->mtime_ns = NOW - 150LL * 86400 * NS;
		f->ctime_ns = NOW - 5 * NS;
	}
	newest = file(m, "/y/z", 0100644, 0, KOF_CA_NONE, dir);
	f = kof_ca_row_mut(m, KOF_CA_E_FILE, newest);
	f->flags &= ~(uint32_t)KOF_CA_FF_BTIME;
	f->ino = 99;
	f->mtime_ns = NOW - 150LL * 86400 * NS;
	f->ctime_ns = NOW - 5 * NS;
	kof_ca_anom_time(&rq);
	ok(fired(m, "TS-6", KOF_CA_E_FILE, newest, &cls) == 1 && cls == 3, "TS-6: newest inode with an old mtime");
	ok(total(m, "TS-6") == 1, "TS-6 only there");
	kof_ca_model_free(m);
}

/* ---- startup, sockets, kernel modules, engine ------------------------------------------------- */

static uint32_t persist(struct kof_ca_model *m, const char *mech, uint16_t att, const char *user, uint32_t flags,
			uint32_t target, uint32_t cfg)
{
	struct kof_ca_persist_in in;
	uint32_t id;
	struct kof_ca_persist *p;

	memset(&in, 0, sizeof in);
	in.att = att;
	in.flags = flags;
	in.mech = mech;
	in.location = "/etc/x";
	in.name = "n";
	in.raw = "raw";
	in.cmdline = "cmd";
	in.user = user;
	in.cfg_file = cfg;
	id = kof_ca_persist_add(m, &in);
	p = kof_ca_row_mut(m, KOF_CA_E_PERSIST, id);
	p->target_file = target;
	return id;
}

static void case_startup(void)
{
	struct kof_ca_model *m = model();
	struct kof_ca_anom_req rq = { m };
	uint32_t P = pkg(m), root, etc, crond, i, s1, s2, s2c, s3, s4, s5, s6, s7, s8, s9, s10, gone, wtarget, owned, evil;
	uint32_t ok_cfg, dis;
	uint8_t cls = 0;
	char p[64];

	printf("\nstartup rules:\n");
	root = file(m, "/", 040755, 0, KOF_CA_NONE, KOF_CA_NONE);
	etc = file(m, "/etc", 040755, 0, P, root);
	crond = file(m, "/etc/cron.d", 040755, 0, P, etc);
	for (i = 0; i < 6; i++) {
		snprintf(p, sizeof p, "/etc/cron.d/pkg%u", i);
		(void)file(m, p, 0100644, 0, P, crond);
	}
	evil = file(m, "/etc/cron.d/zz", 0100644, 0, KOF_CA_NONE, crond);
	ok_cfg = file(m, "/etc/cron.d/pkg0", 0100644, 0, P, crond);
	gone = kof_ca_file_of(m, "/opt/gone", "t");
	((struct kof_ca_file *)kof_ca_row_mut(m, KOF_CA_E_FILE, gone))->flags |= KOF_CA_FF_TRIED;
	wtarget = file(m, "/opt/run.sh", 0100777, 1000, KOF_CA_NONE, root);
	owned = file(m, "/usr/bin/ok", 0100755, 0, P, root);
	s1 = persist(m, "m", KOF_ATT_CRON, "", 0, gone, KOF_CA_NONE);
	s2 = persist(m, "m", KOF_ATT_CRON, "root", 0, wtarget, KOF_CA_NONE);
	s2c = persist(m, "m", KOF_ATT_CRON, "", 0, owned, file(m, "/etc/cron.d/userown", 0100664, 1000, KOF_CA_NONE, crond));
	s3 = persist(m, "m", KOF_ATT_SYSTEMD, "", 0, wtarget, KOF_CA_NONE);
	s4 = persist(m, "m", KOF_ATT_CRON, "", 0, owned, evil);
	s5 = persist(m, "kofw_ca_st_tasks_xml", KOF_ATT_SCHED_TASK, "", KOF_CA_PER_NO_TWIN, KOF_CA_NONE, KOF_CA_NONE);
	s6 = persist(m, "kofw_ca_st_task_cache", KOF_ATT_SCHED_TASK, "", KOF_CA_PER_NO_SD, KOF_CA_NONE, KOF_CA_NONE);
	s7 = persist(m, "kofw_ca_st_com_hijack", KOF_ATT_COM_HIJACK, "alice", KOF_CA_PER_SHADOW | KOF_CA_PER_USER_SCOPE,
		     KOF_CA_NONE, KOF_CA_NONE);
	s8 = persist(m, "kofa_ca_st_ld_preload", KOF_ATT_LD_PRELOAD, "", 0, KOF_CA_NONE, KOF_CA_NONE);
	s9 = persist(m, "kofa_ca_st_authorized_keys", KOF_ATT_SSH_KEY, "alice", KOF_CA_PER_INLINE, KOF_CA_NONE, KOF_CA_NONE);
	s10 = persist(m, "kofw_ca_st_ifeo", KOF_ATT_IFEO, "", 0, KOF_CA_NONE, KOF_CA_NONE);
	dis = persist(m, "m", KOF_ATT_CRON, "", KOF_CA_PER_DISABLED, gone, KOF_CA_NONE);
	(void)persist(m, "m", KOF_ATT_CRON, "", 0, owned, ok_cfg);
	(void)persist(m, "m", KOF_ATT_RUN_KEY, "", KOF_CA_PER_APPROVAL | KOF_CA_PER_NO_TWIN, KOF_CA_NONE, KOF_CA_NONE);
	kof_ca_anom_startup(&rq);
	ok(fired(m, "S-1", KOF_CA_E_PERSIST, s1, &cls) == 1 && cls == 2, "S-1: points at a missing file");
	ok(fired(m, "S-1", KOF_CA_E_PERSIST, dis, NULL) == 0, "S-1 silent on a disabled entry");
	ok(fired(m, "S-1", KOF_CA_E_PERSIST, s2, NULL) == 0, "S-1 silent when the target exists");
	ok(fired(m, "S-2", KOF_CA_E_PERSIST, s2, &cls) == 1 && cls == 1, "S-2: root's entry runs a world-writable file");
	ok(fired(m, "S-2", KOF_CA_E_PERSIST, s2c, NULL) == 1, "S-2: the entry's own file is writable by uid 1000");
	ok(cites(m, "S-2", KOF_CA_E_PERSIST, s2c, KOF_CA_E_FILE, kof_ca_file_find(m, "/etc/cron.d/userown"), "mode"),
	   "S-2 cites the carrier's mode");
	ok(fired(m, "S-3", KOF_CA_E_PERSIST, s3, &cls) == 1 && cls == 3, "S-3: startup program no package owns");
	ok(fired(m, "S-3", KOF_CA_E_PERSIST, s4, NULL) == 0, "S-3 silent on a packaged program");
	ok(fired(m, "S-4", KOF_CA_E_PERSIST, s4, &cls) == 1 && cls == 3, "S-4: unowned cron file among packaged ones");
	ok(total(m, "S-4") == 2, "S-4 on the two entries whose own file is unowned among packaged siblings");
	ok(fired(m, "S-5", KOF_CA_E_PERSIST, s5, &cls) == 1 && cls == 1, "S-5: a task in one source only");
	ok(fired(m, "S-5h", KOF_CA_E_PERSIST, s6, &cls) == 1 && cls == 1, "S-5h: a task without a descriptor");
	ok(fired(m, "S-6", KOF_CA_E_PERSIST, s7, &cls) == 1 && cls == 2, "S-6: a per-user class shadows the machine's");
	ok(fired(m, "S-8", KOF_CA_E_PERSIST, s8, NULL) == 1, "S-8: a preloaded library");
	ok(fired(m, "S-9", KOF_CA_E_PERSIST, s9, NULL) == 1, "S-9: a key bound to a command");
	ok(fired(m, "S-10", KOF_CA_E_PERSIST, s10, NULL) == 1, "S-10: an IFEO entry");
	ok(total(m, "S-5") == 1, "S-5 not on an approval row");
	kof_ca_model_free(m);
}

static void case_net_kmod_engine(void)
{
	struct kof_ca_model *m = model();
	struct kof_ca_anom_req rq = { m };
	uint32_t P = pkg(m), root, exe, own, s0, s1, s2, s3, s4, k0, k1, k2, k3, e0, e1, pr, pr2;
	uint8_t cls = 0;
	struct kof_ca_socket *s;
	struct kof_ca_kmod *k;
	struct kof_ca_eres *e;

	printf("\nsocket, module and engine rules:\n");
	root = file(m, "/", 040755, 0, KOF_CA_NONE, KOF_CA_NONE);
	exe = file(m, "/tmp/bd", 0100755, 0, KOF_CA_NONE, root);
	own = file(m, "/usr/sbin/sshd", 0100755, 0, P, root);
	pr = proc(m, 70, "/tmp/bd", "bd", "bd");
	pr2 = proc(m, 71, "/usr/sbin/sshd", "sshd", "sshd");
	(void)own;
	s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", &s0);
	s->proto = KOF_CA_SK_TCP; s->state = 0x0a; s->inode = 555; s->lport = 4444;   /* no owner: N-1 */
	s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", &s1);
	s->proto = KOF_CA_SK_TCP; s->state = 0x0a; s->inode = 556; s->lport = 31337; s->proc = pr;   /* N-2 */
	s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", &s2);
	s->proto = KOF_CA_SK_TCP; s->state = 0x0a; s->inode = 557; s->lport = 22; s->proc = pr2;   /* packaged: none */
	s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", &s3);
	s->proto = KOF_CA_SK_PACKET; s->inode = 558; s->proc = pr;   /* N-3 */
	s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", &s4);
	s->proto = KOF_CA_SK_TCP; s->state = 0x01; s->inode = 0;   /* time-wait style, no inode: nothing */
	kof_ca_anom_net(&rq);
	ok(fired(m, "N-1", KOF_CA_E_SOCKET, s0, &cls) == 1 && cls == 1, "N-1: a listener nobody holds");
	ok(fired(m, "N-2", KOF_CA_E_SOCKET, s1, &cls) == 1 && cls == 3, "N-2: unowned program on every address");
	ok(fired(m, "N-2", KOF_CA_E_SOCKET, s2, NULL) == 0, "N-2 silent on a packaged daemon");
	ok(fired(m, "N-3", KOF_CA_E_SOCKET, s3, NULL) == 1, "N-3: packet socket of an unowned program");
	ok(total(m, "N-1") == 1, "N-1 not on a socket without an inode");
	m->sock_owner_incomplete = 1;
	kof_ca_anom_net(&rq);
	ok(total(m, "N-1") == 1, "N-1 silent when an owner list was short");
	(void)exe;

	k = kof_ca_add(m, KOF_CA_E_KMOD, "t", &k0);
	k->name = "ext4"; k->seen = KOF_CA_KM_PROCFS | KOF_CA_KM_SYSFS;
	k = kof_ca_add(m, KOF_CA_E_KMOD, "t", &k1);
	k->name = "hidey"; k->seen = KOF_CA_KM_SYSFS;
	k = kof_ca_add(m, KOF_CA_E_KMOD, "t", &k2);
	k->name = "outoftree"; k->seen = KOF_CA_KM_PROCFS | KOF_CA_KM_SYSFS; k->taint = "OE";
	k = kof_ca_add(m, KOF_CA_E_KMOD, "t", &k3);
	k->name = "loose"; k->seen = KOF_CA_KM_PROCFS | KOF_CA_KM_SYSFS;
	k->file = file(m, "/lib/modules/x/loose.ko", 0100644, 0, KOF_CA_NONE, root);
	kof_ca_anom_kmod(&rq);
	ok(fired(m, "K-1", KOF_CA_E_KMOD, k1, &cls) == 1 && cls == 1, "K-1: a module in /sys/module only");
	ok(fired(m, "K-1", KOF_CA_E_KMOD, k0, NULL) == 0, "K-1 silent on a module both views list");
	ok(fired(m, "K-2", KOF_CA_E_KMOD, k2, &cls) == 1 && cls == 2, "K-2: unsigned / out-of-tree taint");
	ok(fired(m, "K-3", KOF_CA_E_KMOD, k3, &cls) == 1 && cls == 3, "K-3: module file no package owns");

	e = kof_ca_add(m, KOF_CA_E_ERESULT, "t", &e0);
	e->entity = KOF_CA_E_PROCESS; e->id = pr; e->object = "pid:70/bd"; e->verdict = "Infected#ELF/Backdoor:X";
	e = kof_ca_add(m, KOF_CA_E_ERESULT, "t", &e1);
	e->entity = KOF_CA_E_FILE; e->id = exe; e->object = "/tmp/bd"; e->anomalies = 0x5; e->anomaly_fmt = 3;
	kof_ca_anom_engine(&rq);
	ok(fired(m, "E-1", KOF_CA_E_ERESULT, e0, &cls) == 1 && cls == 4, "E-1: the engine's verdict, class 4");
	ok(cites(m, "E-1", KOF_CA_E_ERESULT, e0, KOF_CA_E_PROCESS, pr, "source"), "E-1 cites the process row");
	ok(fired(m, "E-2", KOF_CA_E_ERESULT, e1, &cls) == 1 && cls == 2, "E-2: the format's anomaly word");
	ok(fired(m, "E-1", KOF_CA_E_ERESULT, e1, NULL) == 0, "E-1 silent without a verdict");
	kof_ca_model_free(m);
}

static void case_predicates(void)
{
	char why[128], vis[64];

	printf("\npredicates:\n");
	ok(kof_ca_name_hidden("abc", why, sizeof why) == 0, "a plain name hides nothing");
	ok(kof_ca_name_hidden("a\xe2\x80\x8b" "b", why, sizeof why) == 1, "zero width space");
	ok(kof_ca_name_hidden("a\x01" "b", why, sizeof why) == 1, "a control byte");
	ok(kof_ca_name_hidden("a\xff", why, sizeof why) == 1, "not UTF-8");
	ok(kof_ca_name_hidden("a\xc0\xaf", why, sizeof why) == 1, "an overlong form is malformed");
	ok(kof_ca_name_hidden("...", why, sizeof why) == 1, "dots only");
	ok(kof_ca_name_hidden(".", why, sizeof why) == 0 && kof_ca_name_hidden("..", why, sizeof why) == 0, ". and .. are names");
	ok(kof_ca_name_hidden("x ", why, sizeof why) == 1, "a trailing space");
	ok(kof_ca_name_hidden("caf\xc3\xa9", why, sizeof why) == 0, "a letter outside ASCII is not hidden");
	kof_ca_name_visible("up\xc2\xa0" "date ", vis, sizeof vis);
	ok(!strcmp(vis, "update"), "the visible name drops U+00A0 and the trailing space");
	ok(kof_ca_edit_distance("sshd", "sshd", 2) == 0, "distance 0");
	ok(kof_ca_edit_distance("svchost", "svch0st", 2) == 1, "one substitution");
	ok(kof_ca_edit_distance("svchost", "scvhost", 2) == 2, "a transposition is two edits");
	ok(kof_ca_edit_distance("a", "abcdef", 2) == 3, "cut at max + 1");
	ok(kof_ca_magic_exec((const uint8_t *)"\x7f" "ELF\0\0\0\0\0\0\0\0\0\0\0\0") && kof_ca_magic_exec((const uint8_t *)"MZ\0\0\0\0\0\0\0\0\0\0\0\0\0\0") &&
	   kof_ca_magic_exec((const uint8_t *)"#!/bin/sh\0\0\0\0\0\0\0") && !kof_ca_magic_exec((const uint8_t *)"\xff\xd8\xff\0\0\0\0\0\0\0\0\0\0\0\0\0"),
	   "executable magic: ELF, MZ, #!, not JPEG");
}

int main(void)
{
	case_process();
	case_memory();
	case_files();
	case_time();
	case_startup();
	case_net_kmod_engine();
	case_predicates();
	printf("\nca_rules: %d/%d checks passed\n", checks - fails, checks);
	return fails ? 1 : 0;
}
