/*
 * wself.c - the Windows half of kof_self_running (kofself.h): the running image is the file GetModuleFileNameW names,
 * opened once (sharing read, write and delete, like kof_fid_of), its identity from that handle and its content
 * hashed through it; the process key is GetCurrentProcessId() and the creation FILETIME (what the Windows walk reports
 * as start_time). Windows only.
 */
#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <string.h>

#include "wfid.h"
#include "kofself.h"

int kof_self_running(struct kof_self *out)
{
	WCHAR wp[MAX_PATH * 4];
	char path[4096];
	struct kof_fid fid;
	uint8_t h[32];
	HANDLE fh;
	FILETIME c, e, k, u;
	uint64_t start = 0;
	DWORD n;
	int ok = 0, fd;
	FILE *f;

	memset(out, 0, sizeof *out);
	n = GetModuleFileNameW(NULL, wp, MAX_PATH * 4);
	if (!n || n >= MAX_PATH * 4)
		return 0;
	if (WideCharToMultiByte(CP_UTF8, 0, wp, -1, path, (int)sizeof path, NULL, NULL) <= 0)
		return 0;
	fh = CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
			 FILE_ATTRIBUTE_NORMAL, NULL);
	if (fh == INVALID_HANDLE_VALUE)
		return 0;
	if (!kof_fid_of_handle(fh, &fid)) {
		CloseHandle(fh);
		return 0;
	}
	fd = _open_osfhandle((intptr_t)fh, _O_RDONLY | _O_BINARY);
	if (fd < 0) {
		CloseHandle(fh);
		return 0;
	}
	f = _fdopen(fd, "rb");
	if (!f) {
		_close(fd);
		return 0;
	}
	ok = kof_self_hash_stream(f, h);
	fclose(f);
	if (!ok)
		return 0;
	if (GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u))
		start = ((uint64_t)c.dwHighDateTime << 32) | c.dwLowDateTime;
	kof_self_set(out, &fid, h, path, (uint32_t)GetCurrentProcessId(), start);
	return 1;
}

#endif /* _WIN32 */
