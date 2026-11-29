/*
 * wfid.c - what Windows says about a file, as an identity the cache can key on.
 *
 * The Windows half of kof_fid_of, whose Linux half is libkoforbit/antarc/afid.c. One
 * name, two files, one compiled per host - the same arrangement kof_walk_open
 * has and for the same reason: the caller is the same scanner on both, and it
 * should not be reading an #ifdef to find out where it is.
 *
 * NOTHING HERE READS A BYTE OF THE FILE. The handle is opened for metadata
 * only, which is what lets this identify a file the caller has no right to the
 * contents of. What makes an identity trustworthy is that something is
 * watching for writes - see the note at the top of fidset.h.
 */

#include <string.h>
#include <windows.h>

#include "wfid.h"

/*
 * FILETIME IS 100-NANOSECOND TICKS SINCE 1601 and the field is documented in
 * nanoseconds, so it is multiplied out. The epoch stays Windows's and that is
 * deliberate: this number is hashed and compared against itself, never against
 * a Linux one, and shifting it to 1970 would spend an arithmetic step to make
 * two incomparable numbers look comparable.
 */
static uint64_t ft_ns(const FILETIME *ft)
{
	uint64_t t = ((uint64_t)ft->dwHighDateTime << 32) |
		     (uint64_t)ft->dwLowDateTime;

	return t * 100ull;
}

/* The identity of an OPEN handle (kof_fid_of answers it for a path). Non-zero on success. */
int kof_fid_of_handle(void *handle, struct kof_fid *out)
{
	BY_HANDLE_FILE_INFORMATION bi;
	FILE_ID_INFO fid;
	HANDLE h = handle;
	int ok;

	if (!out)
		return 0;
	memset(out, 0, sizeof *out);
	if (!GetFileInformationByHandle(h, &bi))
		return 0;
	if (bi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
				   FILE_ATTRIBUTE_REPARSE_POINT))
		return 0;
	ok = GetFileInformationByHandleEx(h, FileIdInfo, &fid, sizeof fid) != 0;
	if (ok) {
		memcpy(out->volume, &fid.VolumeSerialNumber,
		       sizeof fid.VolumeSerialNumber);
		memcpy(out->node, &fid.FileId, sizeof fid.FileId);
	} else {
		uint64_t vol = bi.dwVolumeSerialNumber;
		uint64_t idx = ((uint64_t)bi.nFileIndexHigh << 32) |
			       bi.nFileIndexLow;
		memcpy(out->volume, &vol, sizeof vol);
		memcpy(out->node, &idx, sizeof idx);
	}
	out->size = ((uint64_t)bi.nFileSizeHigh << 32) | bi.nFileSizeLow;
	out->born = ft_ns(&bi.ftCreationTime);
	out->written = ft_ns(&bi.ftLastWriteTime);
	return 1;
}

int kof_fid_of(const char *path, struct kof_fid *out)
{
	HANDLE h;
	int ok;

	if (!out)
		return 0;
	memset(out, 0, sizeof *out);
	if (!path || !path[0])
		return 0;
	h = CreateFileA(path, FILE_READ_ATTRIBUTES,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			NULL, OPEN_EXISTING,
			FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
			NULL);
	if (h == INVALID_HANDLE_VALUE)
		return 0;
	ok = kof_fid_of_handle(h, out);
	CloseHandle(h);
	return ok;
}
