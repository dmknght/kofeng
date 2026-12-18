#include <kofmod/kofdiagtree.h>

/*
 * tests/sigs/diagnoses/php_request_copy.c
 *
 * STATES: what the request chose named the source or the destination of a file copy (an upload put in place, a dropper copying itself where it was told).
 * Split from php_request_write when a copy became its own word, file-copy (owner 2026-12-18): php_request_write's measured 25 of 76 shells were counted
 * when copy was file-write. EXPECTED TO FIRE ON / MUST NOT FIRE ON: [Unverified] not measured on the shell corpus or on WordPress yet; the synthetic texts it
 * must and must not match are in tests/unit/diag_text_golden.c. A fixture: it checks that search works, it is not a signature.
 *
 * It names capabilities and not functions (the table of PHP names decides which function is which), a head and one tail, and no order.
 */

KOF_DIAG_NAME(php_request_copy);
KOF_DECLARE_DISEASE(KOF_MALTYPE_TROJAN, "script/request-write");
KOF_DIAG_ANALYSIS(KOF_DIAG_ANALYSIS_TEXT);

KOF_DIAG_DECLARE_HEAD(KOF_NUCLEO_REQUEST, 0);
KOF_DIAG_DECLARE_TAIL(KOF_NUCLEO_FILE_COPY);
