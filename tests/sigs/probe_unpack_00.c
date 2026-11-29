/*
 * probe_unpack_00.c - an unpacker that exercises the child-making slots of the
 * module ABI and notes what each one answered.
 *
 * Companion of probe_read_00.c, for the other half of struct kof_content: the slots
 * a module uses to MAKE objects (window, write, done, kind, format, name, note,
 * build, the static decoders, the produced-bytes read and poke, gather, broken,
 * and norm_patch - which makes nothing, so a refusal is its whole answer).
 * It fires on the eight bytes "KOFPRB02" at offset 0, and the byte at offset 8
 * says which family of slots this scan exercises, so that each scan has one
 * observable outcome and a failure names the slot rather than a mix.
 *
 * What it declares is Raw only, and what it needs is the marker, so it opens
 * nothing else; it names a content so that a child it makes is credited to it
 * ("Probe"). Nothing here is a detection.
 */

#include <kofmod/kofsig.h>

KOF_TARGET_FORMAT(KOF_FMT_UNKNOWN);
KOF_ANALYZE_STEP(KOF_ANALYZE_UNPACK);
KOF_TARGET_CONTENT("Probe");

KOF_DEFINE_STR(magic, "KOFPRB02", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);

KOF_DEFINE_UNPACK
{
	static const uint8_t abc[3] = { 'A', 'B', 'C' };
	static const uint8_t xy[2] = { 'x', 'y' };
	static const uint8_t zz[2] = { 'z', 'z' };
	uint8_t buf[32];
	uint64_t n = ctx->obj_size, packed = 0, r;
	uint32_t got, i;

	if (!kof_find_str_at(0u, magic))
		return;

	switch (kof_u8(8)) {
	case 1:
		kof_debug("Probe.window.a", kof_rebuild_window(16, 20));
		kof_debug("Probe.window.b", kof_rebuild_window(40, 8));
		kof_debug("Probe.window.past", kof_rebuild_window(n, 4));
		kof_debug("Probe.window.max", kof_rebuild_window(0xffffffffffffffffull, 4));
		kof_debug("Probe.window.empty", kof_rebuild_window(8, 0));
		kof_debug("Probe.window.wrap", kof_rebuild_window(48, 0xffffffffffffffffull));
		break;
	case 2:
		kof_debug("Probe.write.a", kof_rebuild_write(abc, 3));
		kof_debug("Probe.write.b", kof_rebuild_write(abc, 3));
		kof_debug("Probe.write.zero", kof_rebuild_write(abc, 0));
		kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .kind = KOF_ENT_SCRIPT,
			       .fmt = KOF_FMT_SCRIPT,
			       .name_off = 26, .name_len = 6 });
		kof_rebuild_build("9.99");
		kof_debug("Probe.done", kof_rebuild_done());
		break;
	case 3:
		kof_debug("Probe.write.note", kof_rebuild_write(abc, 3));
		kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .label = "noted" });
		kof_debug("Probe.done.note", kof_rebuild_done());
		break;
	case 4:
		r = kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = 16, .len = 10, .out_hint = 0 });
		kof_debug("Probe.decode", r);
		kof_debug("Probe.decode.bad", kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = n, .len = 10, .out_hint = 0 }));
		kof_debug("Probe.decode.wrap", kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = 16, .len = 0xffffffffffffffffull, .out_hint = 0 }));
		kof_debug("Probe.decode.unknown", kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = 0xffffu, .off = 16, .len = 10, .out_hint = 0 }));
		kof_debug("Probe.done.decode", kof_rebuild_done());
		break;
	case 5:
		/* a stored LZMA2 chunk at 40: control 01, size-1 big endian, data, end 00 */
		got = kuncoat_decompress_peek(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_LZMA2, .off = 40, .len = 9, .buf = buf, .cap = sizeof buf });
		kof_debug("Probe.peek", got);
		kof_debug("Probe.peek.first", buf[0]);
		kof_debug("Probe.peek.short", kuncoat_decompress_peek(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_LZMA2, .off = 40, .len = 9, .buf = buf, .cap = 2 }));
		kof_debug("Probe.peek.past", kuncoat_decompress_peek(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_LZMA2, .off = n, .len = 9, .buf = buf, .cap = sizeof buf }));
		kof_debug("Probe.peek.nocap", kuncoat_decompress_peek(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_LZMA2, .off = 40, .len = 9, .buf = buf, .cap = 0 }));
		kof_debug("Probe.peek.deflate", kuncoat_decompress_peek(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = 16, .len = 10, .buf = buf, .cap = sizeof buf }));
		kof_debug("Probe.peek.child", kof_rebuild_opened());
		break;
	case 6:
		kof_rebuild_write("ABCDEF", 6);
		kof_debug("Probe.poke.ok", kof_rebuild_poke(2, xy, 2));
		kof_debug("Probe.poke.end", kof_rebuild_poke(5, zz, 2));
		kof_debug("Probe.poke.zero", kof_rebuild_poke(0, xy, 0));
		kof_debug("Probe.poke.past", kof_rebuild_poke(6, xy, 1));
		kof_debug("Probe.poke.max", kof_rebuild_poke(0xffffffffffffffffull, xy, 2));
		got = kof_rebuild_read(0, buf, 6);
		kof_debug("Probe.read", got);
		for (i = 0; i < 6; i++)
			packed |= (uint64_t)buf[i] << (8u * i);
		kof_debug("Probe.read.bytes", packed);
		kof_debug("Probe.read.tail", kof_rebuild_read(4, buf, 100));
		kof_debug("Probe.read.end", kof_rebuild_read(6, buf, 4));
		kof_debug("Probe.read.max", kof_rebuild_read(0xffffffffffffffffull, buf, 4));
		kof_debug("Probe.read.nocap", kof_rebuild_read(0, buf, 0));
		kof_rebuild_done();
		break;
	case 7:
		kof_debug("Probe.opened.before", kof_rebuild_opened());
		kof_rebuild_window(16, 4);
		kof_debug("Probe.opened.after", kof_rebuild_opened());
		break;
	case 8:
		kof_rebuild_broken(KOF_BROKEN_DAMAGED);
		break;
	case 9:
		kof_rebuild_broken(99);
		break;
	case 10:
		kof_debug("Probe.gather", kof_rebuild_gather(KOF_SCAN_ALL, 0));
		kof_debug("Probe.gather.nomask", kof_rebuild_gather(0, 0));
		kof_debug("Probe.done.gather", kof_rebuild_done());
		break;
	case 11:
		kof_rebuild_write(abc, 3);
		kof_rebuild_supersedes();
		kof_rebuild_done();
		break;
	case 12:
		kof_debug("Probe.lzma2", kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_LZMA2, .off = 40, .len = 9, .out_hint = 5 }));
		kof_debug("Probe.lzma2.hint0", kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_LZMA2, .off = 40, .len = 9, .out_hint = 0 }));
		kof_debug("Probe.done.lzma2", kof_rebuild_done());
		break;
	case 13:
		/* norm_patch: ranges in increasing order, none overlapping, inside the object, at least their plaintext */
		kof_debug("Probe.npatch.a", kof_norm_patch(16, 8, abc, 3));
		kof_debug("Probe.npatch.overlap", kof_norm_patch(20, 4, abc, 3));
		kof_debug("Probe.npatch.before", kof_norm_patch(8, 4, abc, 3));
		kof_debug("Probe.npatch.past", kof_norm_patch(n, 1, abc, 1));
		kof_debug("Probe.npatch.wrap", kof_norm_patch(60, 0xffffffffffffffffull, abc, 3));
		kof_debug("Probe.npatch.max", kof_norm_patch(0xffffffffffffffffull, 1, abc, 1));
		kof_debug("Probe.npatch.empty", kof_norm_patch(40, 0, abc, 0));
		kof_debug("Probe.npatch.long", kof_norm_patch(40, 2, abc, 3));
		kof_debug("Probe.npatch.null", kof_norm_patch(40, 4, (const void *)0, 3));
		kof_debug("Probe.npatch.b", kof_norm_patch(24, n - 24, xy, 2));
		break;
	case 14:
		/* norm_patch: one byte a range until the host refuses one - the object's bound on them */
		for (r = 0; r < n && kof_norm_patch(r, 1, zz, 1); r++)
			;
		kof_debug("Probe.npatch.count", r);
		break;
	case 15:
		/* kof_rebuild_build is the VERSION alone: a composed name, a format word or the
		 * module's own name is refused whole, and the object then carries no version */
		kof_rebuild_write(abc, 3);
		switch (kof_u8(9)) {
		case 1: kof_rebuild_build("RAW:Probe 1.0"); break;
		case 2: kof_rebuild_build("1.0?x"); break;
		case 3: kof_rebuild_build("PE 2.0"); break;
		case 4: kof_rebuild_build("Probe 2.0"); break;
		case 5: kof_rebuild_build(""); break;
		case 6: kof_rebuild_build("1.0"); kof_rebuild_build("ELF 1.0"); break;
		case 7: kof_rebuild_build("ELF1.0 PEX Probes"); break;
		default: break;
		}
		kof_debug("Probe.done.build", kof_rebuild_done());
		break;
	case 16:
		/* a version said by a module that opens nothing is not the object's */
		kof_rebuild_build("2.0");
		break;
	case 17:
		/* with probe_unpack_01 on the same object: a version said here, nothing opened here,
		 * and the other module opens it - the version is not the other module's */
		kof_rebuild_build("1.7");
		break;
	case 18:
		/* both modules open the object: the first to produce names it */
		kof_rebuild_write(abc, 3);
		kof_rebuild_build("1.8");
		kof_rebuild_done();
		break;
	default:
		break;
	}
}
