/*
 * level_carve_00.c - a test CARVE module that produces the same place twice, so a test can ask what the
 * engine keeps when two productions of one place meet (the same-object rule, oc_kid_push).
 *
 * "LVLC", a mode byte at 4, three bytes of padding, then the content from offset 8:
 *   mode 1  a window of [8, 16) twice: two productions of one place, one child survives
 *   mode 2  that window whole, then the same place declared PARTIAL: the whole one is kept
 *   mode 3  the same place declared PARTIAL, then whole: the whole one replaces it
 *   mode 4  a deflate stream at 8 (its length in byte 5) and a one-byte XOR of [8, 16) into ONE
 *           child: one child at depth + 1, with both transforms
 *   mode 5  [8, 16) decrypted into a child, then a deflate stream at 8 into another, of one place:
 *           one child, the later content, with the bits of both productions
 *   mode 6  the same place twice under two names: two members that share one blob, two children
 *   mode 7  that place once, under mode 6's second name: one child (after a mode 6 object, the index the
 *           rule finds children by must not answer with the earlier object's)
 *   mode 8  that place, then "XY" declared a patch of it at 2: the child with the range rewritten, the rest kept
 *   mode 9  that place, then two patches of different ranges ("AB" at 0, "CD" at 6): both in the one child
 *   mode 10 that place, then a PARTIAL patch "ZZ" at 0: a whole range is not written by a partial one
 *   mode 11 [8, 16) decrypted and declared PARTIAL, then the whole window of that place: the whole one stands
 *           in the partial one's place, with the transform bits of both
 * Constructed bytes only; nothing here is malware.
 */

#include <kofmod/kofsig.h>

KOF_ANALYZE_STEP(KOF_ANALYZE_CARVE);
KOF_TARGET_FORMAT(KOF_FMT_UNKNOWN);
KOF_TARGET_CONTENT("Level-C");

KOF_DEFINE_STR(magic, "LVLC", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);

KOF_DEFINE_UNPACK
{
	const struct kof_rebuild_state_req part = { .size = sizeof part, .state = KOF_REBUILD_PARTIAL,
						     .reason = KOF_BROKEN_DAMAGED };
	uint32_t mode;

	if (!kof_find_str_at(0u, magic) || ctx->obj_size < 16u)
		return;
	mode = kof_u8(4u);
	if (mode == 1u) {
		(void)kof_rebuild_window(8u, 8u);
		(void)kof_rebuild_window(8u, 8u);
	} else if (mode == 2u) {
		(void)kof_rebuild_window(8u, 8u);
		(void)kof_rebuild_state(&part);
		(void)kof_rebuild_window(8u, 8u);
	} else if (mode == 3u) {
		(void)kof_rebuild_state(&part);
		(void)kof_rebuild_window(8u, 8u);
		(void)kof_rebuild_window(8u, 8u);
	} else if (mode == 4u) {
		const struct kof_capsid c = { .algo = KOF_CAPSID_XOR_KEY, .key = (const uint8_t *)"\x5a", .key_len = 1 };

		(void)kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = 8u,
									  .len = kof_u8(5u) });
		(void)kuncoat_decrypt(&(struct kuncoat_decrypt_req){ .cipher = &c, .off = 8u, .len = 8u });
		(void)kof_rebuild_done();
	} else if (mode == 5u) {
		const struct kof_capsid c = { .algo = KOF_CAPSID_XOR_KEY, .key = (const uint8_t *)"\x5a", .key_len = 1 };

		(void)kuncoat_decrypt(&(struct kuncoat_decrypt_req){ .cipher = &c, .off = 8u, .len = 8u });
		(void)kof_rebuild_done();
		(void)kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = 8u,
									  .len = kof_u8(5u) });
		(void)kof_rebuild_done();
	} else if (mode == 6u) {
		(void)kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .label = "one" });
		(void)kof_rebuild_window(8u, 8u);
		(void)kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .label = "two" });
		(void)kof_rebuild_window(8u, 8u);
	} else if (mode >= 8u && mode <= 10u) {
		const struct kof_rebuild_state_req p1 = { .size = sizeof p1, .patch = 1, .at = mode == 8u ? 2u : 0u,
							  .state = mode == 10u ? KOF_REBUILD_PARTIAL : KOF_REBUILD_COMPLETE,
							  .reason = mode == 10u ? KOF_BROKEN_DAMAGED : 0u };
		const struct kof_rebuild_state_req p2 = { .size = sizeof p2, .patch = 1, .at = 6u };

		(void)kof_rebuild_window(8u, 8u);
		(void)kof_rebuild_state(&p1);
		(void)kof_rebuild_write(mode == 8u ? "XY" : mode == 9u ? "AB" : "ZZ", 2u);
		(void)kof_rebuild_done();
		if (mode == 9u) {
			(void)kof_rebuild_state(&p2);
			(void)kof_rebuild_write("CD", 2u);
			(void)kof_rebuild_done();
		}
	} else if (mode == 11u) {
		const struct kof_capsid c = { .algo = KOF_CAPSID_XOR_KEY, .key = (const uint8_t *)"\x5a", .key_len = 1 };

		(void)kof_rebuild_state(&part);
		(void)kuncoat_decrypt(&(struct kuncoat_decrypt_req){ .cipher = &c, .off = 8u, .len = 8u });
		(void)kof_rebuild_done();
		(void)kof_rebuild_window(8u, 8u);
	} else if (mode == 7u) {
		(void)kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .label = "two" });
		(void)kof_rebuild_window(8u, 8u);
	}
}
