/*
 * wca_plat.c - the Windows platform table of CA (kof_ca_platform_native) and its probe. Windows only: the
 * Linux table is libkoforbit/antarc/aca_plat.c, and a host links one of the two, the way it links one
 * kof_walk_open.
 */
#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>

#include "wca.h"
#include "kofevt.h"

int kofw_ca_probe(const struct kof_ca_probe_req *rq, struct kof_ca_probe *out)
{
	HANDLE tok;
	WCHAR path[MAX_PATH * 2];

	(void)rq;
	memset(out, 0, sizeof *out);
	out->platform = KOF_PLAT_WINDOWS;
	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		TOKEN_ELEVATION e;
		DWORD n = 0;

		if (GetTokenInformation(tok, TokenElevation, &e, sizeof e, &n))
			out->elevated = e.TokenIsElevated != 0;
		CloseHandle(tok);
	}
	out->pkg = KOF_CA_PKG_WIN_UNINSTALL;
	if (ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\inetsrv\\config\\applicationHost.config", path,
				      MAX_PATH * 2) &&
	    GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES)
		out->iis = 1;
	memcpy(out->os_id, "windows", 8);
	return 0;
}

static const struct kof_ca_platform win_plat = {
	KOF_PLAT_WINDOWS, kofw_ca_probe, kofw_ca_collect_native, kofw_ca_proc_row, kofw_ca_region_row,
	kofw_ca_stat_native,
};

const struct kof_ca_platform *kof_ca_platform_native(void)
{
	return &win_plat;
}

#endif /* _WIN32 */
