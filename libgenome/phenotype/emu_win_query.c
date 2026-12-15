/*
 * emu_win_query.c - what a protector asks about the MACHINE before it hands over, answered as a clean Windows
 * machine answers it (THM6 item 5, THM5-O1). Part of the interpreter's Windows environment; see emu_win.c and
 * emu_win_private.h.
 *
 * WHY. These are listed exports with no model of their own (emu_win_names.c), and such a name answered 0 with
 * nothing written - for these a wrong answer, not "not available": measured on a Themida i386 loader
 * (update_v101) between 33 M and 225 M instructions, NtQuerySystemInformation(SystemModuleInformation) said
 * "success" over an empty buffer (a machine with no kernel), CharLowerW returned NULL for the string it was given,
 * GetCurrentDirectoryW and GetFileAttributesExW of the program's own file failed, CreateToolhelp32Snapshot,
 * OpenProcessToken, GetUserDefaultUILanguage, OpenThread and GetModuleHandleExW answered 0 - each a machine no user
 * has. A protector that checks its environment reads such an answer as an emulator.
 *
 * WHAT DECIDED update_v101 (measured, one model switched off at a time): its loader takes a snapshot, calls
 * Process32First and Process32Next ONCE, and goes on only when both succeed (a machine with at least two processes);
 * with either failing - the snapshot handle 0, or a list of one - it tears down and calls ExitProcess ~70 M
 * instructions later. With the list below it reaches its .NET program (CLR header, 498 methods, in the clear). No
 * other model here changed where it ends.
 *
 * WHAT THE MACHINE IS. The program is C:\Windows\System32\image.exe (GetModuleFileName's answer, emu_winapi.c), its
 * process id KGENOME_EMU_WIN_PID and thread id KGENOME_EMU_WIN_TID, started by explorer.exe; the current directory
 * starts as the program's directory; the kernel is ntoskrnl.exe with hal.dll, kd.dll and CI.dll; the user's UI
 * language en-US; no thread impersonates. Every answer is consistent with the others (the program's own file exists
 * at the path GetModuleFileName gives, with the size of the file being run).
 *
 * LIMITS, said: CharLowerW/A lower ASCII and Latin-1 only; GetFileAttributesExW/A and GetFileAttributesW/A know the
 * program's file and the three directories on its path, every other name is "not found"; the process list is the
 * fixed one below. NtQuerySystemInformation answers SystemModuleInformation (0xb) and
 * SystemKernelDebuggerInformation (0x23: no kernel debugger); any other class is STATUS_NOT_SUPPORTED, counted as
 * unmodelled - it was "success" over a buffer nobody wrote, which a protector reads as whatever it held (THM6-D3).
 * The A twins (CharLowerA, GetModuleHandleExA, GetFileAttributesExA) are the W models reading and writing bytes
 * (THM6-D2), and GetFileAttributesA asks the same machine as GetFileAttributesExA (it said INVALID for every name,
 * the program's own file included, while the Ex call found it); GetFileAttributesW is the same machine, wide (it
 * had no model and answered 0, "a file", for every name: THM7-D2).
 */
#include "emu_win_private.h"

/* handles this environment gives out for what it models here; CloseHandle answers 1 for any */
#define WQ_H_SNAP   0x3a0u
#define WQ_H_TOKEN  0x3a4u
#define WQ_H_THREAD 0x3a8u

#define WQ_PATH_MAX 260u

/* GetLastError's codes, as Windows numbers them */
#define WQ_E_FILE_NOT_FOUND 2u
#define WQ_E_PATH_NOT_FOUND 3u
#define WQ_E_INVALID_HANDLE 6u
#define WQ_E_NO_MORE_FILES  18u
#define WQ_E_BAD_LENGTH     24u
#define WQ_E_INVALID_PARAM  87u
#define WQ_E_MOD_NOT_FOUND  126u
#define WQ_E_NO_TOKEN       1008u

#define WQ_STATUS_INFO_LENGTH_MISMATCH 0xC0000004u
#define WQ_STATUS_NOT_SUPPORTED        0xC00000BBu

static const char wq_self_dir[] = "C:\\Windows\\System32";
static const char wq_self_path[] = "C:\\Windows\\System32\\image.exe";

static int wq_eq_nocase(const char *a, const char *b)
{
	for (; *a && *b; a++, b++) {
		char x = *a >= 'A' && *a <= 'Z' ? (char)(*a + 32) : *a;
		char y = *b >= 'A' && *b <= 'Z' ? (char)(*b + 32) : *b;

		if (x != y)
			return 0;
	}
	return *a == *b;
}

static void wq_put(struct kgenome_emu *e, uint64_t va, uint64_t v, unsigned n)
{
	uint8_t b[8];

	kof_st_le64(b, v);
	(void)kgenome_emu_mem_wr(e, va, b, n);
}

/* a host string into the guest as UTF-16 (`wide`) or bytes, NUL included */
static void wq_put_str(struct kgenome_emu *e, uint64_t va, const char *s, int wide)
{
	unsigned i, n = (unsigned)strlen(s);

	for (i = 0; i <= n; i++)
		wq_put(e, va + (wide ? 2u * i : i), i < n ? (uint8_t)s[i] : 0u, wide ? 2u : 1u);
}

static const char *wq_cwd(const struct kgenome_emu *e)
{
	return e->win_cwd[0] ? e->win_cwd : wq_self_dir;
}

/* ---- NtQuerySystemInformation(SystemModuleInformation) ------------------------------------------------------ */

static const struct { const char *path; uint32_t size; } wq_kmod[] = {
	{ "\\SystemRoot\\system32\\ntoskrnl.exe", 0x00a46000u },
	{ "\\SystemRoot\\system32\\hal.dll",      0x00066000u },
	{ "\\SystemRoot\\system32\\kd.dll",       0x0000b000u },
	{ "\\SystemRoot\\system32\\CI.dll",       0x000d6000u },
};

/*
 * RTL_PROCESS_MODULES: a ULONG count (padded to 8 on amd64), then one RTL_PROCESS_MODULE_INFORMATION each, 0x11c
 * bytes on i386 and 0x128 on amd64 (Section, MappedBase and ImageBase are pointers). A buffer too small gets
 * STATUS_INFO_LENGTH_MISMATCH with the length it needs, as Windows answers the first, sizing, call.
 */
static uint64_t wq_modules(struct kgenome_emu *e)
{
	const unsigned w = e->bits == 64 ? 8u : 4u, n = (unsigned)(sizeof wq_kmod / sizeof wq_kmod[0]);
	const uint32_t esz = w == 8u ? 0x128u : 0x11cu, hdr = w == 8u ? 8u : 4u, need = hdr + n * esz;
	const uint64_t buf = kgenome_emu_win_arg(e, 1), len = kgenome_emu_win_arg(e, 2) & 0xffffffffu;
	const uint64_t rl = kgenome_emu_win_arg(e, 3);
	uint64_t kbase = w == 8u ? 0xfffff80000000000ull : 0x82000000ull;
	uint8_t ent[0x128];
	unsigned i;

	if (rl)
		wq_put(e, rl, need, 4u);
	if (len < need || !buf)
		return WQ_STATUS_INFO_LENGTH_MISMATCH;
	wq_put(e, buf, n, hdr);
	for (i = 0; i < n; i++) {
		const char *p = wq_kmod[i].path, *f = strrchr(p, '\\') + 1;
		const unsigned o = w == 8u ? 16u : 8u;  /* ImageBase, after Section and MappedBase */

		memset(ent, 0, sizeof ent);
		if (w == 8u)
			kof_st_le64(ent + o, kbase);
		else
			kof_st_le32(ent + o, (uint32_t)kbase);
		kof_st_le32(ent + o + w, wq_kmod[i].size);            /* ImageSize */
		kof_st_le16(ent + o + w + 8u, (uint16_t)i);           /* LoadOrderIndex */
		kof_st_le16(ent + o + w + 12u, 1u);                    /* LoadCount */
		kof_st_le16(ent + o + w + 14u, (uint16_t)(f - p));     /* OffsetToFileName */
		memcpy(ent + o + w + 16u, p, strlen(p));               /* FullPathName[256] */
		(void)kgenome_emu_mem_wr(e, buf + hdr + i * esz, ent, esz);
		kbase += (wq_kmod[i].size + 0xfffu) & ~0xfffu;
	}
	return 0;
}

/* SystemKernelDebuggerInformation: { BOOLEAN KernelDebuggerEnabled, KernelDebuggerNotPresent } = { 0, 1 }. */
static uint64_t wq_kdebug(struct kgenome_emu *e)
{
	const uint64_t buf = kgenome_emu_win_arg(e, 1), len = kgenome_emu_win_arg(e, 2) & 0xffffffffu;
	const uint64_t rl = kgenome_emu_win_arg(e, 3);

	if (rl)
		wq_put(e, rl, 2u, 4u);
	if (len < 2u || !buf)
		return WQ_STATUS_INFO_LENGTH_MISMATCH;
	wq_put(e, buf, 0x0100u, 2u);
	return 0;
}

/* ---- CharLowerW ------------------------------------------------------------------------------------------- */

static uint32_t wq_lower(uint32_t c)
{
	if ((c >= 'A' && c <= 'Z') || (c >= 0xC0u && c <= 0xDEu && c != 0xD7u))
		return c + 32u;
	return c;
}

/* A pointer whose high word is zero is ONE character, lowered and returned; else the string is lowered in place
 * and the pointer returned. `wide`: UTF-16 (CharLowerW), else bytes (CharLowerA). */
static uint64_t wq_charlower(struct kgenome_emu *e, int wide)
{
	const uint64_t p = kgenome_emu_win_arg(e, 0);
	const unsigned cw = wide ? 2u : 1u;
	unsigned i;

	if (p < 0x10000u)
		return wide ? wq_lower((uint32_t)p) : (p & ~0xffull) | wq_lower((uint32_t)p & 0xffu);
	for (i = 0; i < 32768u; i++) {
		uint8_t b[2] = { 0, 0 };
		uint32_t c;

		if (!kgenome_emu_mem_rd(e, p + cw * i, b, cw))
			break;
		c = (uint32_t)b[0] | (uint32_t)b[1] << 8;
		if (!c)
			break;
		if (wq_lower(c) != c)
			wq_put(e, p + cw * i, wq_lower(c), cw);
	}
	return p;
}

/* ---- the current directory and a file's attributes ------------------------------------------------------ */

/* GetCurrentDirectoryW(n, buf): the length without the NUL when it fits, else the size needed with it. */
static uint64_t wq_getcwd(struct kgenome_emu *e)
{
	const uint64_t n = kgenome_emu_win_arg(e, 0) & 0xffffffffu, buf = kgenome_emu_win_arg(e, 1);
	const char *d = wq_cwd(e);
	const uint64_t len = strlen(d);

	if (!buf || n <= len)
		return len + 1u;
	wq_put_str(e, buf, d, 1);
	return len;
}

/* `in` made absolute against the current directory, without a trailing backslash (a root keeps it). */
static void wq_full(const struct kgenome_emu *e, const char *in, char *out, unsigned cap)
{
	size_t k = 0;

	/* bounded by hand: a path longer than `cap` is cut, and a cut path is no name this machine knows */
	if (!(in[0] && in[1] == ':')) {
		const char *d = wq_cwd(e);

		while (*d && k + 1u < cap)
			out[k++] = *d++;
		if (k + 1u < cap)
			out[k++] = '\\';
	}
	while (*in && k + 1u < cap)
		out[k++] = *in++;
	out[k] = 0;
	{
		size_t n = strlen(out);

		if (n > 3u && out[n - 1u] == '\\')
			out[n - 1u] = 0;
	}
}

/* 0x10 a directory on the program's path, 0x20 the program's own file, 0 neither */
static unsigned wq_known(const char *full)
{
	if (wq_eq_nocase(full, wq_self_path))
		return 0x20u;
	if (wq_eq_nocase(full, "C:\\") || wq_eq_nocase(full, "C:\\Windows") || wq_eq_nocase(full, wq_self_dir))
		return 0x10u;
	return 0;
}

/* SetCurrentDirectoryW: a directory this machine has is current from now on; any other is not found. */
static uint64_t wq_setcwd(struct kgenome_emu *e)
{
	char in[WQ_PATH_MAX], full[sizeof e->win_cwd];

	kgenome_emu_win_str(e, kgenome_emu_win_arg(e, 0), in, sizeof in, 1);
	wq_full(e, in, full, sizeof full);
	if (wq_known(full) != 0x10u) {
		e->win_last_error = WQ_E_PATH_NOT_FOUND;
		return 0;
	}
	snprintf(e->win_cwd, sizeof e->win_cwd, "%s", full);
	return 1;
}

/* The attributes of the file argument 0 names (UTF-16 or bytes), 0 when this machine has no such file (and the
 * last error says so): the one reading of a name every GetFileAttributes* call shares. */
static unsigned wq_attr_of(struct kgenome_emu *e, int wide)
{
	char in[WQ_PATH_MAX], full[sizeof e->win_cwd];
	unsigned a;

	kgenome_emu_win_str(e, kgenome_emu_win_arg(e, 0), in, sizeof in, wide);
	wq_full(e, in, full, sizeof full);
	a = in[0] ? wq_known(full) : 0u;
	if (!a)
		e->win_last_error = WQ_E_FILE_NOT_FOUND;
	return a;
}

/* GetFileAttributesA: the attributes, or INVALID_FILE_ATTRIBUTES (all ones, as the stub always answered it). */
uint64_t kgenome_emu_win_file_attr(struct kgenome_emu *e, int wide)
{
	const unsigned a = wq_attr_of(e, wide);

	return a ? a : (uint64_t)-1;
}

/* GetFileAttributesExW/A(name, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA *): attributes, three FILETIMEs,
 * the size high and low. */
static uint64_t wq_attr_ex(struct kgenome_emu *e, int wide)
{
	/* 2024-01-01 00:00 UTC, as a FILETIME: the date the machine's files carry */
	static const uint64_t ft = 0x01da3c457689c000ull;
	const uint64_t out = kgenome_emu_win_arg(e, 2);
	unsigned a, i;

	if (kgenome_emu_win_arg(e, 1) || !out) {
		e->win_last_error = WQ_E_INVALID_PARAM;
		return 0;
	}
	a = wq_attr_of(e, wide);
	if (!a)
		return 0;
	wq_put(e, out, a, 4u);
	for (i = 0; i < 3u; i++)
		wq_put(e, out + 4u + 8u * i, ft, 8u);
	wq_put(e, out + 28u, a == 0x20u ? e->self_n >> 32 : 0u, 4u);
	wq_put(e, out + 32u, a == 0x20u ? e->self_n & 0xffffffffu : 0u, 4u);
	return 1;
}

/* ---- the process list ------------------------------------------------------------------------------------ */

static const struct { uint32_t pid, ppid, threads; const char *exe; } wq_proc[] = {
	{ 0u,     0u,     4u,  "[System Process]" },
	{ 4u,     0u,     160u, "System" },
	{ 0x1c8u, 4u,     2u,  "smss.exe" },
	{ 0x22cu, 0x220u, 12u, "csrss.exe" },
	{ 0x27cu, 0x220u, 3u,  "wininit.exe" },
	{ 0x2d4u, 0x27cu, 9u,  "services.exe" },
	{ 0x2e0u, 0x27cu, 10u, "lsass.exe" },
	{ 0x3a4u, 0x2d4u, 22u, "svchost.exe" },
	{ KGENOME_EMU_WIN_PARENT_PID, 0x3e4u, 80u, "explorer.exe" },
	{ KGENOME_EMU_WIN_PID, KGENOME_EMU_WIN_PARENT_PID, 1u, "image.exe" },
};

/*
 * OpenProcess(access, inherit, pid), answered from the same process list: a process this machine does not have is
 * ERROR_INVALID_PARAMETER (87), as Windows answers; one that runs as another account (the system processes above
 * explorer.exe in the table) is ERROR_ACCESS_DENIED (5) to a program that is not elevated, which this one is not; the
 * program itself, its parent and a process it started (KGENOME_EMU_WIN_CHILD_PID) are opened. MEASURED: the msfvenom
 * evasion template opens pid 4 (System) with PROCESS_ALL_ACCESS and returns from main when that succeeds - a sandbox
 * that runs elevated - so "success for any pid" took it out of its own payload path (GXcFWlT.exe, 86 instructions).
 */
static uint64_t wq_open_process(struct kgenome_emu *e)
{
	const uint32_t pid = (uint32_t)kgenome_emu_win_arg(e, 2);
	unsigned i;

	if (pid == KGENOME_EMU_WIN_PID || pid == KGENOME_EMU_WIN_PARENT_PID || pid == KGENOME_EMU_WIN_CHILD_PID) {
		e->win_last_error = 0;
		return KGENOME_EMU_WIN_H_PROCESS;
	}
	for (i = 0; i < sizeof wq_proc / sizeof wq_proc[0]; i++)
		if (wq_proc[i].pid == pid) {
			e->win_last_error = 5u;         /* ERROR_ACCESS_DENIED */
			return 0;
		}
	e->win_last_error = 87u;                        /* ERROR_INVALID_PARAMETER */
	return 0;
}

static uint64_t wq_snapshot(struct kgenome_emu *e)
{
	e->win_snap_at = 0;
	return WQ_H_SNAP;
}

/*
 * Process32First/Next (A and W): PROCESSENTRY32 is dwSize, cntUsage, th32ProcessID, th32DefaultHeapID (a pointer),
 * th32ModuleID, cntThreads, th32ParentProcessID, pcPriClassBase, dwFlags, szExeFile[260] - 296/556 bytes on i386
 * (A/W), 304/568 on amd64. A dwSize below that is ERROR_BAD_LENGTH; past the last process, ERROR_NO_MORE_FILES.
 */
static uint64_t wq_proc32(struct kgenome_emu *e, int first, int wide)
{
	const unsigned w = e->bits == 64 ? 8u : 4u, n = (unsigned)(sizeof wq_proc / sizeof wq_proc[0]);
	const uint64_t h = kgenome_emu_win_arg(e, 0), pe = kgenome_emu_win_arg(e, 1);
	const uint32_t want = w == 8u ? (wide ? 568u : 304u) : (wide ? 556u : 296u);
	const unsigned o = w == 8u ? 16u : 12u;      /* th32DefaultHeapID */
	uint8_t b[4] = { 0 };
	uint32_t sz;
	unsigned i;

	if ((h & 0xffffffffu) != WQ_H_SNAP) {
		e->win_last_error = WQ_E_INVALID_HANDLE;
		return 0;
	}
	if (!pe || !kgenome_emu_mem_rd(e, pe, b, 4u) || (sz = kof_ld_le32(b)) < want) {
		e->win_last_error = WQ_E_BAD_LENGTH;
		return 0;
	}
	if (first)
		e->win_snap_at = 0;
	if (e->win_snap_at >= n) {
		e->win_last_error = WQ_E_NO_MORE_FILES;
		return 0;
	}
	i = e->win_snap_at++;
	{
		uint8_t z[568];

		memset(z, 0, sizeof z);
		kof_st_le32(z, sz);
		(void)kgenome_emu_mem_wr(e, pe, z, want);
	}
	wq_put(e, pe + 8u, wq_proc[i].pid, 4u);
	wq_put(e, pe + o + w + 4u, wq_proc[i].threads, 4u);
	wq_put(e, pe + o + w + 8u, wq_proc[i].ppid, 4u);
	wq_put(e, pe + o + w + 12u, 8u, 4u);                  /* pcPriClassBase: NORMAL */
	wq_put_str(e, pe + o + w + 20u, wq_proc[i].exe, wide);
	return 1;
}

/* ---- the token, the thread, the language, a module by name or address ---------------------------------- */

static uint64_t wq_process_token(struct kgenome_emu *e)
{
	const uint64_t out = kgenome_emu_win_arg(e, 2);

	if (!out) {
		e->win_last_error = WQ_E_INVALID_PARAM;
		return 0;
	}
	wq_put(e, out, WQ_H_TOKEN, e->bits == 64 ? 8u : 4u);
	return 1;
}

static uint64_t wq_thread_token(struct kgenome_emu *e)
{
	const uint64_t out = kgenome_emu_win_arg(e, 3);

	if (out)
		wq_put(e, out, 0u, e->bits == 64 ? 8u : 4u);
	e->win_last_error = WQ_E_NO_TOKEN;      /* the thread does not impersonate */
	return 0;
}

static uint64_t wq_open_thread(struct kgenome_emu *e)
{
	if ((kgenome_emu_win_arg(e, 2) & 0xffffffffu) != KGENOME_EMU_WIN_TID) {
		e->win_last_error = WQ_E_INVALID_PARAM;
		return 0;
	}
	return WQ_H_THREAD;
}

/* GetModuleHandleExW/A(flags, name or address, HMODULE *): FROM_ADDRESS (4) asks which module holds an address. */
static uint64_t wq_module_ex(struct kgenome_emu *e, int wide)
{
	const uint64_t fl = kgenome_emu_win_arg(e, 0), p = kgenome_emu_win_arg(e, 1), out = kgenome_emu_win_arg(e, 2);
	const unsigned w = e->bits == 64 ? 8u : 4u;
	uint64_t h = 0;

	if (!out) {
		e->win_last_error = WQ_E_INVALID_PARAM;
		return 0;
	}
	if (fl & 4u) {
		unsigned m;

		if (p >= e->img_lo && p < e->img_hi)
			h = e->win_image_base;
		for (m = 0; !h && m < kgenome_emu_win_mod_count(); m++) {
			const uint64_t mb = kgenome_emu_win_mod_base(m, e->bits);

			if (mb && p >= mb && p - mb < KGENOME_EMU_WIN_MOD_SPAN)
				h = mb;
		}
	} else if (!p) {
		h = e->win_image_base;
	} else {
		char name[128];

		kgenome_emu_win_str(e, p, name, sizeof name, wide);
		h = kgenome_emu_win_mod_of(e, name);
		if (!h)
			h = kgenome_emu_win_fake_find(e, name);
	}
	wq_put(e, out, h, w);
	if (!h) {
		e->win_last_error = WQ_E_MOD_NOT_FOUND;
		return 0;
	}
	return 1;
}

uint64_t kgenome_emu_win_query_do(struct kgenome_emu *e, const char *name, int *mine)
{
	*mine = 1;
	if (!strcmp(name, "NtQuerySystemInformation") || !strcmp(name, "ZwQuerySystemInformation")) {
		const uint64_t cls = kgenome_emu_win_arg(e, 0) & 0xffffffffu;

		if (cls == 0xbu)
			return wq_modules(e);
		if (cls == 0x23u)
			return wq_kdebug(e);
		e->unmodelled++;        /* a class with no model: said, and not "success" */
		return WQ_STATUS_NOT_SUPPORTED;
	} else if (!strcmp(name, "CharLowerW") || !strcmp(name, "CharLowerA")) {
		return wq_charlower(e, name[9] == 'W');
	} else if (!strcmp(name, "GetCurrentDirectoryW")) {
		return wq_getcwd(e);
	} else if (!strcmp(name, "SetCurrentDirectoryW")) {
		return wq_setcwd(e);
	} else if (!strcmp(name, "GetFileAttributesW")) {
		return kgenome_emu_win_file_attr(e, 1);         /* the machine GetFileAttributesA and the Ex twins ask */
	} else if (!strcmp(name, "GetFileAttributesExW") || !strcmp(name, "GetFileAttributesExA")) {
		return wq_attr_ex(e, name[19] == 'W');
	} else if (!strcmp(name, "OpenProcess")) {
		return wq_open_process(e);
	} else if (!strcmp(name, "CreateToolhelp32Snapshot")) {
		return wq_snapshot(e);
	} else if (!strcmp(name, "Process32First") || !strcmp(name, "Process32FirstW")) {
		return wq_proc32(e, 1, name[strlen(name) - 1u] == 'W');
	} else if (!strcmp(name, "Process32Next") || !strcmp(name, "Process32NextW")) {
		return wq_proc32(e, 0, name[strlen(name) - 1u] == 'W');
	} else if (!strcmp(name, "OpenProcessToken")) {
		return wq_process_token(e);
	} else if (!strcmp(name, "OpenThreadToken")) {
		return wq_thread_token(e);
	} else if (!strcmp(name, "GetUserDefaultUILanguage")) {
		return 0x409u;                  /* en-US */
	} else if (!strcmp(name, "OpenThread")) {
		return wq_open_thread(e);
	} else if (!strcmp(name, "GetModuleHandleExW") || !strcmp(name, "GetModuleHandleExA")) {
		return wq_module_ex(e, name[17] == 'W');
	}
	*mine = 0;
	return 0;
}
