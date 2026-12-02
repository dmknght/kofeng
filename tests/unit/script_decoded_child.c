/*
 * script_decoded_child - SCR-2 (and SCR-1, the same root): a span a script's view DECODED is asked its own language.
 *
 * A shell script carries a PHP program base64-encoded and runs it through a file (`echo '<b64>' | base64 -d > f; php f`).
 * The shell's view decodes the span in place (kof_exe_decode_ex: base64 = norm in place, owner's child-level rule), and the
 * view is declared the PARENT's language (script_declare: 625 Backdoor.Shell.Agent samples need it typed shell). Before the
 * fix the PHP was never typed PHP anywhere: no object of language PHP, so its eval() island was never resolved and the next
 * layer stayed encoded (SCR-1: the view itself is a form and is not formed again).
 *
 * RED on base (measured): no EMBEDDED child that begins "<?php" with subtype PHP; no island under it.
 * GREEN after: the decoded span is an EMBEDDED child (KOF_XF_DECODED), typed by its own sniff (its view is PHP), and its eval()
 * argument is an island (EMBEDDED, KOF_XF_EVALUATED) whose bytes are the inner program.
 * A span that decodes to the parent's own language, or to text with no format of its own, makes no child (CK below).
 *
 * WHY THE OLD TESTS MISSED IT: (a)/(b) - every script-view test (normalizer_script.c, script_island_child.c,
 * script_view_stands.c) decodes a span of the SAME language or of plain text; no fixture held a second language inside a
 * decoded span, so the line that declares the view's language was executed but never with a foreign payload.
 */

#include <stdio.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/kofcore/kofmod/kofsig.h"
#include "../../libkofeng/kofcore/kofmod/script.h"

static int failures;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

/* <?php eval(base64_decode('JGtvZl9pbm5lcj0iS09GLUlOTkVSLVBIUCI7')); ?>  base64-encoded, run by the shell through a file */
#define SHELL_PHP \
	"#!/bin/bash\n" \
	"echo -n 'PD9waHAgZXZhbChiYXNlNjRfZGVjb2RlKCdKR3R2Wmw5cGJtNWxjajBpUzA5R0xVbE9Ua1ZTTFZCSVVDSTcnKSk7ID8+Cg==' | base64 -d > /tmp/x.php; php /tmp/x.php\n"

/* the same shape, the payload a line of shell: the parent's own language, no child */
#define SHELL_SHELL \
	"#!/bin/bash\n" \
	"echo -n 'ZWNobyBLT0YtU0FNRS1MQU5HVUFHRS1QQVlMT0FEOyBpZCA+IC9kZXYvbnVsbAo=' | base64 -d > /tmp/x.sh; sh /tmp/x.sh\n"

static const char INNER[] = "$kof_inner=\"KOF-INNER-PHP\";";

struct seen {
	int objects;
	int php_child;          /* EMBEDDED, DECODED, begins "<?php" */
	int php_view;           /* its own view, typed PHP: the child was read as PHP by itself */
	int island;             /* the eval() argument, resolved: EMBEDDED + EVALUATED, bytes = INNER */
	int embedded_other;     /* any EMBEDDED child that is not one of the two above */
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = user;

	s->objects++;
	if (res->level == KOF_LEVEL_NORMALIZE && res->subtype == KOF_SCRIPT_PHP && name && strstr(name, "decoded@"))
		s->php_view++;
	if (res->level != KOF_LEVEL_EMBEDDED || !bytes)
		return 0;
	if (len >= 5u && !memcmp(bytes, "<?php", 5) && (res->xf & KOF_XF_DECODED) && !(res->xf & KOF_XF_EVALUATED))
		s->php_child++;
	else if ((res->xf & KOF_XF_EVALUATED) && len == sizeof INNER - 1u && !memcmp(bytes, INNER, (size_t)len))
		s->island++;
	else
		s->embedded_other++;
	return 0;
}

int main(void)
{
	static const char *db = "build/release/databases";
	struct kof_engine *eng = keng_open(db);
	struct kof_scanner *sc;
	struct kof_scan_option opt;
	struct seen s;

	if (!eng) {
		printf("script decoded child: no database at %s - nothing tested\n", db);
		return 0;
	}
	sc = kscan_new(eng);
	CK(sc != NULL, "no scanner");
	if (!sc) {
		keng_close(eng);
		return 1;
	}
	memset(&opt, 0, sizeof opt);
	opt.heur_level = KOF_HEUR_LEVEL_MAX;    /* the forms pass runs at this level (scan_forms.c) */

	memset(&s, 0, sizeof s);
	CK(kscan_bytes(sc, SHELL_PHP, strlen(SHELL_PHP), "drop.sh", &opt, on_object, &s) > 0, "SHELL_PHP not scanned");
	CK(s.php_child == 1, "SCR-2: the decoded span \"<?php ...\" is no child typed PHP of its own (got %d of %d objects)",
	   s.php_child, s.objects);
	CK(s.php_view == 1, "SCR-2: the decoded child was not typed PHP by its own parse (its view: %d)", s.php_view);
	CK(s.island == 1, "SCR-1: the decoded PHP's eval() argument was never resolved to an island (got %d)", s.island);

	memset(&s, 0, sizeof s);
	CK(kscan_bytes(sc, SHELL_SHELL, strlen(SHELL_SHELL), "drop2.sh", &opt, on_object, &s) > 0, "SHELL_SHELL not scanned");
	CK(s.php_child == 0 && s.embedded_other == 0,
	   "a span decoded to the parent's own language made a child (php %d, other %d): it is the view's, in place",
	   s.php_child, s.embedded_other);

	kscan_free(sc);
	keng_close(eng);
	if (failures) {
		printf("script decoded child: %d failure(s)\n", failures);
		return 1;
	}
	printf("script decoded child: ok\n");
	return 0;
}
