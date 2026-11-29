#ifndef KUNCOAT_UNCOAT_H
#define KUNCOAT_UNCOAT_H

/*
 * uncoat.h - the one public header of kuncoat, the algorithms that grow without
 * a forecast. Buffers and a budget in, bytes and a status out; the lib reads no
 * engine state and writes no global state.
 *
 * THREE PARTS, and no fourth:
 *
 *   decompressors/  inflate, bunzip (bzip2), lzma (and LZMA2), lzx, lzhuf, lzw, ppmd,
 *                   rar3, rar5, nrv2, aplib, lzmat, ovba, aspack, and the branch
 *                   and call filters that go with decompression (bcj, bcj2,
 *                   mpress, the MPRESS call filter). Each has its own header with its
 *                   own entry points.
 *   decryptors/     the keyed ciphers - XOR_KEY, XOR_COUNTER, XOR_ADD32,
 *                   PLACEHOLDER_SUB, X86_SUB_CHAIN, RC4 - run through
 *                   kuncoat_transform.
 *   decoders/       the text codings - B64, HEX, URL, ADD, CAESAR, REVERSE, run
 *                   through kuncoat_transform, and textcode (a85, ahx, rle).
 *
 * Unpacking a packer statically is a routine in bases/ that calls these
 * algorithms; a packer-specific algorithm (ASPack's block decoder, MPRESS's call
 * filter, UPX's unfilter) is still an algorithm and lives with the
 * decompressors.
 *
 * TODO(owner) 2026-11-19, PREDICTING WHETHER A STRING IS ENCRYPTED OR OBFUSCATED (owner: "cần phải có thuật toán dự đoán
 * đoạn data bị encrypt. cái này dành cho uncoat, là general nhưng sẽ phát triển specific cho từng loại như pe, elf và
 * scripting"; then: "Không phải đánh dấu. Chỉ là có phương pháp dự đoán đoạn data là string bị mã hóa ... cái này sẽ dùng để
 * trở thành anomalies phục vụ sample collection với sample chưa có signature").
 *   WHAT IT IS: not a marker of regions. A PREDICTOR applied to strings that a finder already produced, answering "is this
 *   string encrypted / obfuscated?" with its evidence. Example: the Delphi string finder (kofmod/delphi.h; to become an engine
 *   API) lists the program's UnicodeString literals; the predictor then says, for each, whether it looks like plain text or a
 *   coded one - without knowing any family's cipher (the Fsysna strings were found this way only because its cipher was
 *   known; a new family's would not be).
 *   WHAT IT IS FOR: an ANOMALY the engine reports (e.g. "N of M strings of this program look encrypted", with the strings),
 *   for SAMPLE COLLECTION of samples that no signature matches yet. It is a lead, never a verdict, and never decrypts.
 *   GENERAL PART (here, format-free, a string in): evidence such as the character-class mix and its distance from natural
 *   text and identifiers, printable-ratio, bigram plausibility, entropy for the length, repetition/period, fixed-ratio
 *   expansion (Fsysna: 3 printable units per plain char), base64/hex/char-code shape, and whether one of this lib's own
 *   transforms turns it into plausible text. Each answer carries its evidence and a state (PROVEN / SUSPECT / UNKNOWN).
 *   SPECIFIC FEEDERS, each in its own lib (kofeng/CLAUDE.md section 12): which strings to ask about and what plain looks like
 *   there - PE / ELF (kgenome): toolchain string records (Delphi, later others), resource strings, .rdata tables, stack-built
 *   strings; SCRIPTING (the script route): literals and concatenations reaching eval-like sinks, long base64/hex/char-code
 *   literals, number arrays fed to a decoder (obfuscation as well as encryption).
 *   Rules: measure false positives on clean programs' strings (GUIDs, hashes, base64 assets, minified code are legitimately
 *   odd); UNKNOWN is not "plain"; a cap bounds cost and is reported.
 *
 * <status.h> is the status every part reports (enum kuncoat_status);
 * kuncoat_transform (transform.h) is the single entry point for the decryptors
 * and the decoders. A caller that needs one decompressor may include its header
 * (<decompressors/inflate.h>) alone; a caller that uses more than one part
 * includes this.
 */

#include "status.h"
#include "transform.h"

#include "uncoat_io.h"
#include "decompressors/method.h"
#include "decompressors/aplib.h"
#include "decompressors/aspack.h"
#include "decompressors/bcj.h"
#include "decompressors/bcj2.h"
#include "decompressors/mpress.h"
#include "decompressors/bunzip.h"
#include "decompressors/inflate.h"
#include "decompressors/lzhuf.h"
#include "decompressors/lzma.h"
#include "decompressors/lzmat.h"
#include "decompressors/lzw.h"
#include "decompressors/lzx.h"
#include "decompressors/nrv2.h"
#include "decompressors/ovba.h"
#include "decompressors/ppmd.h"
#include "decompressors/rar3.h"
#include "decompressors/rar5.h"

#include "decryptors/ciphers.h"

#include "decoders/codings.h"
#include "decoders/textcode.h"

#endif /* KUNCOAT_UNCOAT_H */
