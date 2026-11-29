/*
 * probe_unpack_01.c - the SECOND unpacker on probe_unpack_00's objects, so that a test can put two
 * modules of one step on one object: which module's name and version the object carries
 * (kof_result.opened_by, packer_build) when more than one module speaks about it.
 *
 * Fires on the same marker as probe_unpack_00 ("KOFPRB02" at 0) and only in the modes that ask for a
 * second voice (byte 8): 17 and 18 make one child "XYZ" and say no version. It names a content of its
 * own ("Probe-B") so the two modules are told apart by the name the engine reports. Nothing here is a
 * detection.
 */

#include <kofmod/kofsig.h>

KOF_TARGET_FORMAT(KOF_FMT_UNKNOWN);
KOF_ANALYZE_STEP(KOF_ANALYZE_UNPACK);
KOF_TARGET_CONTENT("Probe-B");

KOF_DEFINE_STR(magic, "KOFPRB02", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);

KOF_DEFINE_UNPACK
{
	static const uint8_t xyz[3] = { 'X', 'Y', 'Z' };

	if (!kof_find_str_at(0u, magic))
		return;
	if (kof_u8(8) != 17 && kof_u8(8) != 18)
		return;
	kof_rebuild_write(xyz, 3);
	kof_rebuild_done();
}
