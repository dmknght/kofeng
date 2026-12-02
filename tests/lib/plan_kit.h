/*
 * plan_kit.h - the rows of the owner's two test plans of 2026-12-01 (PLAN-<part>.<n>: /mnt/games/kofeng-test-plan-pipeline-uncoat-script.txt;
 * PLAN2-<part>.<n>: /mnt/games/kofeng-test-plan-phan-con-thieu.txt) that no existing test asserts.
 *
 * ONE ROW KIT: the rows, the checks, the known-failure list (KNOWN-FAIL / FIXED) and the summary are adv_kit.h's (tests/lib/genome/adv_kit.h), named
 * here in the plans' spelling; nothing of it is written a second time. PK_ROW(id, text) .. PK_END(); PK(cond, fmt, ...) marks the open row failed and
 * prints what the engine or the lib answered; pk_known_set(list, n) names the rows that fail today with the known-defect id of their sink. A row the
 * plan leaves to an owner's choice is PK_SKIP(id, question): it prints the question and asserts nothing (counted apart, not in the summary's rows).
 * pk_summary(file) is adv_summary: non-zero when a row not in the known list failed or a known row passed.
 * adv_kit.h names kgenome's headers; a test of libuncoat alone that includes this calls none of kgenome's functions (its helpers are static and unused,
 * so the link against libkuncoat.a alone still proves the lib needs no other).
 */
#ifndef KOF_TESTS_PLAN_KIT_H
#define KOF_TESTS_PLAN_KIT_H

#include "genome/adv_kit.h"

#define PK_UNUSED ADV_UNUSED
#define PK_ROW(id, what) ROW_BEGIN(id, what)
#define PK_END() ROW_END()
#define PK(c, ...) CKR(c, __VA_ARGS__)
#define pk_known_set(k, n) adv_known_set(k, n)
#define pk_summary(file) adv_summary(file)

static unsigned pk_skips;

static PK_UNUSED void PK_SKIP(const char *id, const char *question)
{
	printf("ROW %-10s SKIP  -- open question for the owner: %s\n", id, question);
	pk_skips++;
}

#endif /* KOF_TESTS_PLAN_KIT_H */
