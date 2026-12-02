/*
 * wspill.c - the Windows half of kofspill.h: a checked directory on disk where the engine's
 * spill files are made, unnamed once closed and owner-only. The checks and why are in kofspill.h.
 *
 * NOT COMPILED ON THE LINUX HOST THIS TREE IS BUILT ON (no cross compiler there): written to
 * the same contract as aspill.c and to be built and tested on Windows before it is trusted.
 *
 * Windows has no openat, so the directory is held open WITHOUT FILE_SHARE_DELETE for the life
 * of the handle: it cannot be renamed, deleted or replaced by a junction while files are made
 * in it by path, which is what openat buys on Linux. A reparse point (junction, symbolic link)
 * as the directory itself is refused. Each file is CREATE_NEW (an existing name, a planted
 * link included, is refused), shared with nobody, FILE_FLAG_DELETE_ON_CLOSE and
 * FILE_ATTRIBUTE_TEMPORARY, with a protected DACL that grants the owner alone. Whether others
 * may write into the directory (the sticky question on Linux) is not asked: the default place
 * is the user's own temporary directory, and an explicit one is the host's choice (the limit;
 * the next check is reading the directory's DACL for a write grant to another SID).
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include "../spill/kofspill.h"

/* RtlGenRandom, exported by advapi32 as SystemFunction036 (the kofscanner link names advapi32). */
BOOLEAN NTAPI SystemFunction036(PVOID buf, ULONG len);

struct kof_spill_dir {
	HANDLE dh;
	wchar_t path[MAX_PATH + 1];
	uint64_t free_at_open;
};

const char *kof_spill_dir_why(int why)
{
	switch (why) {
	case KOF_SPILL_DIR_OK:         return "ok";
	case KOF_SPILL_DIR_OPEN:       return "cannot be opened as a directory";
	case KOF_SPILL_DIR_LINK:       return "is a reparse point (link or junction)";
	case KOF_SPILL_DIR_OWNER:      return "is owned by another account";
	case KOF_SPILL_DIR_SHARED:     return "others may write into it";
	case KOF_SPILL_DIR_RAM:        return "is a RAM disk";
	case KOF_SPILL_DIR_UNWRITABLE: return "no file can be made in it";
	case KOF_SPILL_DIR_NOMEM:      return "out of memory";
	default:                       return "unknown";
	}
}

static int owner_ok(HANDLE dh)
{
	PSID owner = NULL, me = NULL;
	PSECURITY_DESCRIPTOR sd = NULL;
	HANDLE tok = NULL;
	BYTE buf[256];
	DWORD n = 0;
	int ok = 0;

	if (GetSecurityInfo(dh, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd) != ERROR_SUCCESS)
		return 0;
	if (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) || IsWellKnownSid(owner, WinLocalSystemSid))
		ok = 1;
	else if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) &&
		 GetTokenInformation(tok, TokenUser, buf, sizeof buf, &n)) {
		me = ((TOKEN_USER *)(void *)buf)->User.Sid;
		ok = EqualSid(owner, me) != 0;
	}
	if (tok)
		CloseHandle(tok);
	LocalFree(sd);
	return ok;
}

static int is_ramdisk(const wchar_t *path)
{
	wchar_t root[MAX_PATH + 1];

	if (!GetVolumePathNameW(path, root, MAX_PATH))
		return 0;
	return GetDriveTypeW(root) == DRIVE_RAMDISK;
}

static int make_file(const struct kof_spill_dir *d)
{
	SECURITY_ATTRIBUTES sa;
	PSECURITY_DESCRIPTOR sd = NULL;
	wchar_t name[MAX_PATH + 40];
	HANDLE h = INVALID_HANDLE_VALUE;
	unsigned k;
	int fd;

	/* protected DACL, full access for the owner and nobody else */
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)", SDDL_REVISION_1, &sd, NULL))
		return -1;
	sa.nLength = sizeof sa;
	sa.lpSecurityDescriptor = sd;
	sa.bInheritHandle = FALSE;
	for (k = 0; k < 16u && h == INVALID_HANDLE_VALUE; k++) {
		unsigned long long r = 0;

		if (!SystemFunction036(&r, sizeof r))
			break;
		_snwprintf(name, sizeof name / sizeof name[0], L"%ls\\kof%016llx.tmp", d->path, r);
		name[sizeof name / sizeof name[0] - 1] = 0;
		h = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, &sa, CREATE_NEW,
				FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
		if (h == INVALID_HANDLE_VALUE && GetLastError() != ERROR_FILE_EXISTS)
			break;
	}
	LocalFree(sd);
	if (h == INVALID_HANDLE_VALUE)
		return -1;
	fd = _open_osfhandle((intptr_t)h, _O_RDWR | _O_BINARY);
	if (fd < 0)
		CloseHandle(h);
	return fd;
}

int kof_spill_dir_open(const char *path, struct kof_spill_dir **out)
{
	struct kof_spill_dir *d;
	BY_HANDLE_FILE_INFORMATION fi;
	ULARGE_INTEGER fr;
	int fd;

	*out = NULL;
	d = calloc(1, sizeof *d);
	if (!d)
		return KOF_SPILL_DIR_NOMEM;
	if (path) {
		if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, d->path, MAX_PATH)) {
			free(d);
			return KOF_SPILL_DIR_OPEN;
		}
	} else if (!GetTempPathW(MAX_PATH, d->path)) {
		free(d);
		return KOF_SPILL_DIR_OPEN;
	}
	{
		size_t n = wcslen(d->path);

		while (n > 3 && (d->path[n - 1] == L'\\' || d->path[n - 1] == L'/'))
			d->path[--n] = 0;
	}
	/* no FILE_SHARE_DELETE: the directory cannot be renamed or replaced while it is held */
	d->dh = CreateFileW(d->path, FILE_LIST_DIRECTORY | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
			    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
	if (d->dh == INVALID_HANDLE_VALUE) {
		free(d);
		return KOF_SPILL_DIR_OPEN;
	}
	if (!GetFileInformationByHandle(d->dh, &fi) || !(fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
		kof_spill_dir_close(d);
		return KOF_SPILL_DIR_OPEN;
	}
	if (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
		kof_spill_dir_close(d);
		return KOF_SPILL_DIR_LINK;
	}
	if (!owner_ok(d->dh)) {
		kof_spill_dir_close(d);
		return KOF_SPILL_DIR_OWNER;
	}
	if (is_ramdisk(d->path)) {
		kof_spill_dir_close(d);
		return KOF_SPILL_DIR_RAM;
	}
	fd = make_file(d);
	if (fd < 0) {
		kof_spill_dir_close(d);
		return KOF_SPILL_DIR_UNWRITABLE;
	}
	_close(fd);
	if (GetDiskFreeSpaceExW(d->path, &fr, NULL, NULL))
		d->free_at_open = fr.QuadPart;
	*out = d;
	return KOF_SPILL_DIR_OK;
}

uint64_t kof_spill_dir_free(const struct kof_spill_dir *d)
{
	return d ? d->free_at_open : 0u;
}

int kof_spill_dir_file(void *dir)
{
	const struct kof_spill_dir *d = dir;

	return d ? make_file(d) : -1;
}

int kof_spill_dir_space(void *dir, int fd, uint64_t *avail)
{
	const struct kof_spill_dir *d = dir;
	ULARGE_INTEGER fr;

	(void)fd;
	if (!d || !GetDiskFreeSpaceExW(d->path, &fr, NULL, NULL))
		return 0;
	*avail = fr.QuadPart;
	return 1;
}

void kof_spill_dir_close(struct kof_spill_dir *d)
{
	if (!d)
		return;
	if (d->dh && d->dh != INVALID_HANDLE_VALUE)
		CloseHandle(d->dh);
	free(d);
}
