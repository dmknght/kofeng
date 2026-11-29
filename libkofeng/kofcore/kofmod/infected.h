/*
 * infected.h - the two kinds of range a module may mark.
 *
 * A SHARED HEADER FOR TWO CONSTANTS, which is worth a file because both sides
 * need them and neither may include the other: `kofeng.h` is the host's API
 * and `kofmod/kofsig.h` is the module's, and the whole point of keeping them
 * apart is that a module cannot reach the engine's internals. A duplicated
 * pair of numbers would be two places to change and one to forget.
 *
 * See `struct kof_infected` in kofeng.h for what the marks are for.
 */
#ifndef KOFENG_INFECTED_H
#define KOFENG_INFECTED_H

/*
 * THEY CALL FOR OPPOSITE ACTIONS, which is why there are two and not a flag.
 * BODY is the malware's own bytes - what a removal cuts out. DAMAGE is the
 * host's own bytes that were overwritten - what a repair puts back. A reader
 * that treated them alike would offer to delete the program's entry point.
 */
#define KOF_INF_BODY   0u
#define KOF_INF_DAMAGE 1u

/*
 * TODO(owner) 2026-11-19, A THIRD KIND FOR AN INTACT HOST. A prepending infector leaves the host program whole, after its
 * own body: the host's range is neither BODY (cut out) nor DAMAGE (put back), and today no mark fits it. The smallest
 * addition is `#define KOF_INF_HOST 2u` ("the original program, intact: keep it, extract it"); it is an ABI word, so the
 * owner decides. Until then bases/decoders/delphi_xjoin_00.c marks only BODY and delivers the host as a child object.
 *
 * REFERENCE CASE FOR INFECTOR ANALYSIS (owner 2026-11-19: "note lại cách file này infect để làm cơ sở phân tích cho
 * infector sau này"). Source: the incident analysis of a Delphi EXE-prepending worm (Unit1/TForm1, Dropbox C2), samples
 * incident_soctrang/filedata_1 (worm copy, version 1107) and filedata_2 (infected EXE); checked byte for byte against the
 * analyst's extractor (extract_c2_config.py) and implemented in bases/decoders/delphi_xjoin_00.c.
 *   - WORM COPY:  [worm PE][u32 size before the append][enc("xAF" + 4 digits), 21 bytes]
 *   - INFECTED:   [worm copy, carrying the VICTIM'S ICON][original EXE, untouched][u32 len(original)][enc("xJoinFt"), 21 bytes]
 *                 so the original starts at size - 25 - len and ends at size - 25; BODY = [0, size - 25 - len) and the
 *                 25-byte trailer. The trailer is encrypted with the family's string cipher (3 output chars per input char).
 *   - HOW IT RUNS: the infected file starts as the worm; the worm writes the original back out under the same name followed
 *     by U+00A0 (a no-break space, so it looks identical in a listing) and runs it, so the user sees the program work. A
 *     file whose name ends with U+00A0 is that restored artefact, not an infection.
 *   - HOW IT SPREADS: a copy installed as %WINDIR%\Svchost.exe hooks Explorer and infects the EXEs of browsed folders
 *     (the "exe" filter, "*.*" mask); %APPDATA%\icsys.ico holds the victim icon it grafts on.
 * General lessons for an infector module: (1) the layout lives in the TAIL (trailer + length field), so a reader must
 * work from the end of the file; (2) the host is intact and recoverable, which is what KOF_INF_HOST would mark; (3) the
 * worm is a full PE ahead of the host, so the object is the WORM by its headers and the host only appears as a child;
 * (4) the icon is the victim's, so an icon-based judgement of the file is wrong by construction.
 *
 * OPEN WORK ON THIS FAMILY, written as notes only (owner 2026-11-19: "không code gì thêm. toàn bộ vấn đề chỉ đưa vào
 * comment"). They are here and not in the module because a file under bases/ carries no such comment (its pack bytes follow
 * its source lines). The module is bases/decoders/delphi_xjoin_00.c, `kof_unpack`.
 *   - TODO(owner) RENAME: the family is Fsysna (also named Banctelan, Dacic; the owner left the choice). The module and its
 *     test should be named for it (fsysna_00.c, tests/unit/fsysna.c, notes Fsysna.*); "xJoinFt" stays only as the literal
 *     marker string. A rename moves the pack bytes.
 *   - TODO(owner) REDUNDANT CHILD (M, owner: "sao file filedata_2 kia sinh ra một mớ child object?"): on an infected EXE the
 *     module opens the WORM COPY as a window child although the root object already IS the worm (it sits at offset 0, its
 *     headers are the root's). filedata_2 gives 6 objects: x, x//0 (worm copy), x//0//0:norm, x//1 (original), x//1//0:norm,
 *     x//2:norm; the worm bytes are scanned twice and get a second view. Fix: do not open the worm copy; declare the root's
 *     own string records through norm_patch (as on a worm copy, filedata_1); keep the BODY marks; keep the ORIGINAL as the one
 *     child. Expected: x, x//0 (original), its :norm, x's :norm. A started fix exists unmerged in fix_xjhot (abandoned).
 *   - TODO(owner) EVIDENCE BEYOND THE MARKER: recognition rests only on encoded strings - the 21-byte trailer decrypting to
 *     "xJoinFt" with a fitting length, and a literal decrypting to it. A variant that changes the marker or the trailer is
 *     missed. Next evidence: the cipher routines themselves (decrypt sub_64AD28, encrypt sub_64A004 in the samples), whose
 *     shape is the constants 21, 13, 14, the moduli 10 / 27 / 37 / 78, the divisor 100 and Random(12); recognised from the code
 *     (function table + constants, not a fixed byte pattern, so a recompile does not lose it) and marked as a place.
 *   - TODO(owner) DETECTION SIGNATURE (paused by the owner before any code): a diagnose with two diseases, INFECTED HOST (worm
 *     prepended to an intact original) and WORM COPY, resting on the module's notes and marks; catalog declarations deferred
 *     while the module is a test. Expected: filedata_1 = worm copy (trailer "xAF1107"), filedata_2 = infected host; 0
 *     verdicts on the 78 Delphi files and the 10,367 PE corpus listed in the measurement notes.
 *   - TODO(owner) CURE, to be written DISABLED (owner: "Cure thì viết dự phòng không enable"): restore the original program,
 *     bytes [size - 25 - len, size - 25) of the infected file. On filedata_2 the expected result is sha256
 *     382b5aea9ceca0e73652bc6976b3893b2c72f4731258e2b644e8c36ea297f9aa (1,910,040 bytes; the worm part is
 *     d15cf7ca967e8b06fac7ea5a26de663f476d5ce4510e78af49296c13771fee53), matching the analyst's extractor's `restore`.
 */

#endif /* KOFENG_INFECTED_H */
