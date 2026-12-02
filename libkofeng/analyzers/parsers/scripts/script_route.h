/*
 * script_route.h - which lexer of the lib a script is read with, if any.
 *
 * The parsers directory routes and the lib reads: this says which language of
 * libgenome/textual a script kind is, and nothing about how it is read. A kind with no
 * lexer there is answered 0 and is not formed. Today that is KOF_SCRIPT_ANY only: the other fifteen kinds are lexed by the lib. What a script computes is the
 * lib's too (objctx_script_consts.c), for every language its evaluator serves.
 */

/*
 * TODO(owner) 2026-11-21, THE SCRIPT PIPELINE FOR UNKNOWN-MALWARE COLLECTION (owner's design, experimental; owner: "pipeline sẽ là
 * normalize + tokenize; sử dụng thuật toán để scoring anomalies -> phù hợp collection unknown malware; normalize ở tầng decrypt,
 * deobfuscate đã biết; scan ... có thể không chỉ sử dụng một thuật toán mà có thể 3 thuật toán ... mỗi thuật toán cover một kiểu").
 *   ORDER (owner, corrected 2026-11-21: "norm cơ bản (tokenize) -> đánh giá anomalies rồi mới đi deobfus các kiểu"):
 *   (1) basic normalize + tokenize with the ONE lexer of the language (libgenome/textual, per island: script_islands.h) -> (2) anomaly
 *   scoring on those tokens -> (3) known decrypt / deobfuscate -> (4) scan. The anomaly is measured on the script AS WRITTEN, before
 *   any known deobfuscation removes the evidence of obfuscation.
 *   Coordinator's optional suggestion, NOT the owner's design: a second scoring after step 3 would show obfuscation left over that no
 *   known deobfuscator removed. Only if the owner asks for it.
 *   SCORERS (owner: "thử nghiệm là sẽ thử nghiệm hết và chọn thuật toán hợp nhất"): EVERY candidate is run in the experiment and the
 *   fittest is chosen from the results - Mahalanobis with Ledoit-Wolf, OAS and MCD covariance; per-feature Median/MAD; character and
 *   token n-gram Jensen-Shannon divergence (single and multi-scale); feature-ratio variants; conformal calibration over each. Same corpus,
 *   same split, same metrics (TPR at fixed FPR, per-transformation coverage: concat, lookup, encoded string, rename, arithmetic, flatten,
 *   dynamic exec, dead code; minified clean code; cross-project, cross-obfuscator). Several may be kept if the results show each covers a
 *   kind the others miss; kept scorers stay SEPARATE evidence, never summed into one number.
 *   OUTPUT: an ANOMALY (kof anomaly with score, conformal p-value and the deviating features), per island and per object, feeding sample
 *   collection; never a verdict. Thresholds come from conformal calibration on a large clean corpus PER LANGUAGE (minified, generated
 *   and bundled clean code included); the first 8-pair experiment (clean max D=6.97, obfuscated min 9.54) is promising but cannot set a
 *   threshold: 6.97 already sits near the 1e-4 tail of a chi-square(18), so the clean tail is heavier than Gaussian. Measure next on
 *   real obfuscators (samples/php_shells, Webshell-Collection) against WordPress-scale clean code; compression ratio is dropped.
 */
#ifndef KOFENG_SCRIPT_ROUTE_H
#define KOFENG_SCRIPT_ROUTE_H

#include <stdint.h>

struct kgenome_ledger;

/* enum kgenome_textual_lang_id for a KOF_SCRIPT_* kind, or KGENOME_TEXTUAL_LANG_NONE (0). */
uint32_t kof_script_textual_lang(uint8_t kind);

/*
 * Is byte `at` of a script of `kind` CODE - outside every string and every comment, as the lib's lexer reads that kind (kgenome_textual_lex over the
 * bytes up to it). 1 when the kind has no lexer: "cannot tell" and "is code" are the same answer here, the safe one for the sniff that asks (a tag named
 * by a file whose first line says another language: is it in that language's code, or in a string or a comment of it). This replaced the table-driven
 * kof_lex_is_code_at, which read the comment openers and quotes of script_norm.c's rows a second time.
 */
int kof_script_is_code_at(uint8_t kind, const uint8_t *p, uint32_t n, uint32_t at);

/*
 * IS THIS SCRIPT OBJECT CODE FROM ITS FIRST BYTE (owner-agreed island design point 5, 2026-11-14: "the child declares its language and
 * that it starts in code mode"). The one carrier is the object's own entry: `ctx->entry_off` 0 - the code is entered at byte 0 - for a
 * text its producer declared code (an eval()/create_function() argument the text route resolved: objctx_script.c declares it so), and
 * KOF_NA for every script the parser read (its code is entered at a tag, or the language has no tags). It replaced the parse's
 * `tag_len == 0` read as a flag, which a made-up kof_script_info for the island carried.
 */
struct kof_obj_ctx;
int kof_script_from_code(const struct kof_obj_ctx *ctx);

/*
 * WHAT AN ENTRY KIND SAYS ABOUT A SCRIPT OBJECT: KOF_ENT_SCRIPT ("code meant to run") is code from its first byte - an island the text
 * route resolved, a pdf's javascript action. A host that rebuilds a context from an object's bytes (a tool: the parse sets KOF_NA) passes
 * the engine's kof_result.entry_kind here, so its context says what the engine's did: kof_script_mark_code.
 */
int kof_script_entry_is_code(uint32_t entry_kind);
void kof_script_mark_code(struct kof_obj_ctx *ctx);

/*
 * THE FUNCTIONS AND THE ISLANDS OF A SCRIPT OBJECT, from one lex - the engine-side adapter for kgenome_script_parts
 * (libgenome/celllysis/script_islands.h), which takes the lib's own language id and cannot translate KOF_SCRIPT_* itself (a lib never
 * includes kofmod/script.h). The one call every place that needs a script's function table or islands makes (objctx_diag.c's funcs_of,
 * the similarity cut of a context with no live scan, kofexamine), exactly as kof_genome_obj is for ELF/PE. The language is ctx->subtype,
 * code-from-the-first-byte is kof_script_from_code(ctx); `p`/`n` the object's bytes; `want` KGENOME_SCRIPT_PART_*.
 */
struct kgenome_script_parts;
/* `led`: the ledger the lex's working text is charged to while it is made (the object's: objctx_script_parts.c; NULL for a tool). */
void kof_script_parts_build(const struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n, uint32_t want, struct kgenome_script_parts *out,
			    struct kgenome_ledger *led);

/* The function table alone (kof_script_parts_build with no islands): the tools' table of names. */
struct kgenome_func_set;
void kof_script_funcs_build(const struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n, struct kgenome_func_set *out);

/*
 * THE ISLANDS OF A SCRIPT AS PLACES: the level-0 islands of the server layer (script_islands.h), in file order and never overlapping, allocated to
 * their number (no cap: the module ABI's kof_script_info.island holds 256 and this does not); the count, 0 when there are none. `*out` is malloc'd
 * (NULL when 0): the caller frees it. The SCORE stage hands them to the obfuscation scores (scan_forms.c, sx_script_score).
 */
struct kgenome_script_islands;
struct kgenome_diag_text_place;
uint32_t kof_script_places(const struct kgenome_script_islands *isl, struct kgenome_diag_text_place **out);

/*
 * THE LINE AND COLUMN OF A BYTE OF A SCRIPT, the engine's one count (it was objctx_script.c's island_line_of, which counted LF only and served the
 * island's label; owner, 2026-11-23: the obfuscation table shows a place as L<line>-C<column>). Both 1-based; a line ends at LF, at CR, and at
 * CRLF taken as one break; the column counts BYTES from the line's first byte. `at` past `n` is taken as `n`. A cursor walks forward only, so
 * offsets asked in increasing order cost one pass over the text (the places of an island table); an offset before the cursor restarts it.
 * TODO(owner) 2026-11-23: 1-based, bytes not characters, CR/LF/CRLF one break each - the defaults applied until the owner says otherwise.
 */
struct kof_line_cur {
	uint64_t i, line, start;        /* the next byte to read, the line it is on, where that line starts; zero: the text's start */
};
void kof_script_line_col(const uint8_t *p, uint64_t n, uint64_t at, struct kof_line_cur *cur, uint64_t *line, uint64_t *col);

#endif /* KOFENG_SCRIPT_ROUTE_H */
