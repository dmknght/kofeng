/*
 * script_parse.c - the interpreter a text file names for itself.
 *
 * See script_parse.h for why this is in the parser table at all and script.h
 * for why a kind is not a format.
 *
 * NOTHING HERE GUESSES, AND THAT SENTENCE NOW HAS AN EXCEPTION WITH A NUMBER
 * ON IT.
 *
 * The original rule: both signals are a file saying what it is - a "#!" line
 * is an instruction to the kernel, and "<?php" is a tag with one meaning. A
 * language recognised from its syntax would be a guess, and the cost of a
 * wrong one is not a missed detection but a WRONG PRECONDITION: a PHP rule
 * declining an object it should have seen, silently, because something decided
 * the file was Python.
 *
 * That rule left the three Windows scripting languages out entirely. VBScript,
 * JScript and PowerShell announce nothing - no shebang, no tag - so a bare
 * .vbs, .js or .ps1 came back UNRECOGNISED while KOF_SCRIPT_VBS, _JS and _PSH
 * sat in the enum with no way to be reached. The tags this knew were a Linux
 * convention and a webshell convention; the Windows surface had neither.
 *
 * "@echo off" for batch was already the exception, and it was the exception
 * without saying so. So the position is stated instead: a language with no
 * marker may be recognised from a construct that its syntax REQUIRES and the
 * others do not have, and the claim has to be MEASURED in both directions
 * before it ships. See tagless_kind for the constructs and for the numbers:
 * 149 of 152 real scripts on this machine claimed, 0 of 189 documentation and
 * configuration files claimed.
 */

#include <string.h>

#include "../../../kofcore/kofcore.h"
#include "script_parse.h"
#include "scantext.h"
#include "php_parse.h"
#include "svrpage_parse.h"
#include "markup_parse.h"
#include "cfm_parse.h"
#include "script_route.h"
#include "../kofformat.h"

const uint32_t kof_script_region_bits[] = {
	KOF_SCAN_SCRIPT_HEADER, KOF_SCAN_SCRIPT_BODY, KOF_SCAN_SCRIPT_MARKUP
};

const char *kof_script_region_name(uint32_t bit)
{
	switch (bit) {
	case KOF_SCAN_SCRIPT_HEADER: return "KOF_SCAN_SCRIPT_HEADER";
	case KOF_SCAN_SCRIPT_BODY:   return "KOF_SCAN_SCRIPT_BODY";
	case KOF_SCAN_SCRIPT_MARKUP: return "KOF_SCAN_SCRIPT_MARKUP";
	default:                     return NULL;
	}
}

/*
 * THE PARTITION, which is the reason there are regions here at all.
 *
 * Every byte of an object belongs to exactly one region and the corpus fuzz
 * asserts it on every parse. A format with no regions fails that outright -
 * measured, on the first shebang script the corpus contained - so "a script has
 * no structure" is true about its syntax and false about this.
 *
 * Two extents, and between them they are [0, size) exactly: the header is the
 * line that named the interpreter and the body is the rest. Either may be
 * empty and an empty one is not emitted, which is what keeps the union exact
 * when a file is nothing but its shebang.
 */
static uint32_t script_resolve_scan(const struct kof_obj_ctx *ctx, uint32_t mask,
				    struct kof_range *out, uint32_t max_out)
{
	const struct kof_script_info *s =
		(const struct kof_script_info *)ctx->file_header;
	uint32_t n = 0;
	uint64_t hdr, end, lead;

	if (!s || !out || max_out == 0)
		return 0;
	/*
	 * A LANGUAGE THE LIB LEXES HAS NO REGIONS. Header, body and markup were the parser's cut of a page along its tags,
	 * and the lexer reads the page by what each byte is (code, string, comment, markup) in one pass: a cut of the file
	 * made first is a second reading of the same thing, and for a webshell, which is mostly string literals, a
	 * partition along its HTML says little. What such an object has is the whole of it (KOF_SCAN_ALL, which the host
	 * answers without a parser). A language with no lexer keeps the cut.
	 */
	if (kof_obj_regionless(ctx))
		return 0;
	/*
	 * THREE MARKS: what the page opened with before its tag, where the
	 * header ends, and where the code starts. For php the last two are the
	 * same - it has no header, so its tag opens a body block like every
	 * other one.
	 */
	lead = s->tag_off < ctx->obj_size ? s->tag_off : ctx->obj_size;
	hdr = lead + s->head_len;
	if (hdr > ctx->obj_size)
		hdr = ctx->obj_size;
	end = ctx->obj_size;

	/*
	 * THE MARKUP A PAGE OPENS WITH, before it reaches its tag. Not the
	 * header: see kof_script_info.tag_off for what calling it one cost.
	 */
	if ((mask & KOF_SCAN_SCRIPT_MARKUP) && lead > 0) {
		out[n].off = 0;
		out[n].len = lead;
		n++;
	}
	if ((mask & KOF_SCAN_SCRIPT_HEADER) && hdr > lead && n < max_out) {
		out[n].off = lead;
		out[n].len = hdr - lead;
		n++;
	}

	/*
	 * NO ISLANDS: the shape this format had before server pages, and the
	 * one every shebang script still has. The body is the rest, less a
	 * closing tag if there is one, and there is no markup.
	 */
	if (!s->n_island) {
		if ((mask & KOF_SCAN_SCRIPT_BODY) && hdr < end &&
		    n < max_out) {
			out[n].off = hdr;
			out[n].len = end - hdr;
			n++;
		}
		return n;
	}

	/*
	 * A SERVER PAGE, WALKED ONCE. The islands are in file order and do not
	 * overlap, so one walk emits both regions: each island is BODY and each
	 * gap before it is MARKUP. `at` is where the last region ended, which
	 * is what makes the union exact without a second pass to check it.
	 *
	 * Running out of `max_out` stops the walk rather than skipping ahead,
	 * because a caller that asked for fewer extents than the page has is
	 * asking for a prefix of it, not for a partition with a hole in it.
	 */
	{
		uint64_t at = hdr;
		uint16_t i;

		for (i = 0; i < s->n_island && n < max_out; i++) {
			uint64_t io = s->island[i].off;
			uint64_t il = s->island[i].len;

			if (io < at)
				continue;       /* inside the header */
			if ((mask & KOF_SCAN_SCRIPT_MARKUP) && io > at) {
				out[n].off = at;
				out[n].len = io - at;
				if (++n == max_out)
					break;
			}
			if ((mask & KOF_SCAN_SCRIPT_BODY) && il) {
				out[n].off = io;
				out[n].len = il;
				n++;
			}
			at = io + il;
		}
		if ((mask & KOF_SCAN_SCRIPT_MARKUP) && at < ctx->obj_size &&
		    n < max_out) {
			out[n].off = at;
			out[n].len = ctx->obj_size - at;
			n++;
		}
	}
	return n;
}

const char *kof_script_anomaly_name(unsigned index)
{
	/* By BIT POSITION, like every other format's - the reader walks the
	 * anomaly word and asks for each bit it finds set. */
	if (index == 0)
		return "ISLANDS_FULL";
	return NULL;
}

/*
 * HOW FAR IN TO LOOK.
 *
 * A shebang is at offset zero by definition. A tag need not be: a page opens
 * with HTML and reaches its first "<?php" wherever it reaches it. Four kilobytes
 * was measured too small on the first try - a file with four hundred lines of
 * comment above the tag came out unrecognised - so the window is sixty-four,
 * which is where a bound stops being about hiding and starts being about not
 * walking a large text file twice.
 */
#define SCRIPT_LOOK 65536u

/* A byte that does not occur in text. NUL is the one that matters: it is what
 * separates a script from a binary whose magic nothing recognised. */
static int binary_byte(uint8_t c)
{
	return c == 0x00u;
}

/*
 * TEXT UP TO THE THING THAT NAMED THE INTERPRETER, and no further.
 *
 * Scanning a fixed window instead threw away the case worth having: a PHP file
 * whose tail is a binary payload. hehe.php is exactly that shape - "<?php" at
 * offset zero, then __HALT_COMPILER() and a phar archive - and a NUL anywhere
 * in the first four kilobytes refused it. The bytes that decide whether this is
 * a script are the ones BEFORE the tag; what a script carries after it is the
 * scanner's business, not the sniff's.
 */
static int looks_like_text(kof_buf f, uint64_t n)
{
	uint64_t i;

	for (i = 0; i < n; i++)
		if (binary_byte(f.p[i]))
			return 0;
	return 1;
}

/*
 * WHICH LANGUAGE CLAIMS THE FILE - asked of each in turn, and NOT answered
 * here.
 *
 *     <?php  <?=                     php_parse.c
 *     <%@  <%                        svrpage_parse.c   (asp, aspx, jsp)
 *     <cfoutput and friends          ColdFusion
 *     @echo off                      batch
 *
 * The first two are a call each because the rule for where a tag ends is the
 * LANGUAGE's - php's is five bytes, a server page's is the whole run of
 * directives - and a table of tags could only have said the short answer. The
 * last two are here because there is nothing more to them than the marker: no
 * regions to carve, no islands, and so no file to put them in.
 *
 * ASKED IN LENGTH ORDER WITHIN A FAMILY, which each file does for itself: "<%@"
 * before "<%" because the longer one is the more specific answer.
 */
/*
 * `fam` is the FAMILY and `kind` the language, and they are two answers because
 * a page can have the first without the second: kof_svr_kind declines when a
 * page carries no marker naming which of the three it is, and KOF_SCRIPT_ANY is
 * a correct answer there. The family is what decides how the file is CARVED, so
 * carving on the kind would have left exactly those pages unsplit.
 */
/* The public spelling - kofmod/script.h - so the value the parser computes and
 * the value kof_module_precond reads are one set of numbers. */
enum { FAM_NONE  = KOF_SFAM_NONE, FAM_PHP = KOF_SFAM_PHP,
       FAM_SVR   = KOF_SFAM_SVR,  FAM_CFM = KOF_SFAM_CFM,
       FAM_HTML  = KOF_SFAM_HTML };

/*
 * THE THREE WINDOWS LANGUAGES WITH NO TAG AT ALL.
 *
 * Batch above is the precedent and the reason: a language with no marker gets
 * recognised by a construct that is not a construct in any of the others. VBS,
 * JScript and PowerShell are the same problem, and until this existed a bare
 * .vbs, .js or .ps1 came back UNRECOGNISED - measured, all three - while the
 * engine already had KOF_SCRIPT_VBS, _JS and _PSH to name them with. The tags
 * it knew were shebangs, which are Linux, and server-page markers, which are
 * webshells; the Windows script surface had no way in.
 *
 * WHAT MAKES A MARKER USABLE HERE. It has to be a thing the language's own
 * syntax requires and the others do not have. So:
 *
 *   PowerShell   verb-noun cmdlets and the switches that drive them. Nothing
 *                else writes New-Object or -EncodedCommand.
 *   VBScript     the VB block enders and the WSH object model. "Dim " is
 *                NOT here: it is a word in English and this reads prose.
 *   JScript      ActiveXObject, which is the Windows scripting host's own,
 *                and console.log. Neither appears in prose or in config.
 *
 * POWERSHELL IS ASKED FIRST because its scripts legitimately contain the
 * others' markers - New-Object -ComObject WScript.Shell has both - while the
 * reverse does not happen. Order is the whole disambiguation.
 *
 * THE SEARCH IS THE WHOLE WINDOW, not the first 256 bytes the batch test uses.
 * A Windows .ps1 opens with a licence header and a synopsis block; the first
 * cmdlet can be a page down. Measured on the scripts this machine ships: a
 * 256-byte window found a third of what the full window did.
 *
 * KOF_SCRIPT_ANY MEANS NO, and a caller must treat it that way - see the one
 * place this is called.
 */
/*
 * A POWERSHELL CMDLET, RECOGNISED AS A SHAPE AND NOT AS A NAME.
 *
 * A list of cmdlet names was tried first and it is the wrong instrument:
 * measured on the 140 ASCII PowerShell scripts this machine ships, twelve
 * named cmdlets found 81 of them. The ones it missed were not unusual - they
 * open with Add-Type, Set-Alias, Use-WindowsUnattend - and no list ever
 * catches them, because a module defines its own cmdlets and there are
 * thousands.
 *
 * What IS closed is the VERB. Microsoft publishes the approved verb set and
 * requires cmdlets to use it, so `Verb-Noun` is a syntax rather than a
 * vocabulary, and matching the syntax is both shorter and complete.
 *
 * THE TOKEN BOUNDARY IS WHAT MAKES IT SAFE. A bare substring search for
 * "get-" matches "widget-style", and "set-" matches "offset-x" in a
 * stylesheet. So the verb has to START a word - preceded by nothing, or by
 * something that cannot be part of an identifier - and the hyphen has to be
 * followed by a letter, because "Get- " is prose and "Get-Item" is a call.
 */
/*
 * Does this document carry a <script> element with a body - an opening tag
 * that closes, and a "</script" after it.
 *
 * BOTH ENDS REQUIRED, because "<script" on its own is what a page ABOUT
 * javascript writes: documentation, a tutorial, an html escape in prose. The
 * pair is what says something is meant to run.
 */
static int mk_has_script(kof_buf f, uint64_t look)
{
	uint64_t i, gt, k;
	const uint8_t *e;

	/*
	 * The old form walked every position of `look` asking kof_txt_tag_at
	 * whether "<script" started there, then - having found one - walked
	 * every position again for the closing tag. Two naive searches, and it
	 * only ever looks at the FIRST opening tag, so the outer walk was
	 * finding one position and paying for the whole buffer to do it.
	 */
	i = kof_txt_find(f, 0, look, "<script", 7u);
	if (i == KOF_TXT_NONE)
		return 0;

	e = memchr(f.p + i + 7u, '>', (size_t)(f.n - (i + 7u)));
	if (!e)
		return 0;
	gt = (uint64_t)(e - f.p);

	k = kof_txt_find(f, gt + 1u, f.n, "</script", 8u);
	return k != KOF_TXT_NONE;
}

static int psh_ident(uint8_t c)
{
	return kof_is_alnum(c) || c == '_' || c == '.' || c == '-';
}

static int psh_cmdlet(kof_buf f, uint64_t look)
{
	static const char *const verb[] = {
		"add", "clear", "close", "copy", "enter", "exit", "find",
		"format", "get", "hide", "join", "lock", "move", "new", "open",
		"optimize", "pop", "push", "redo", "remove", "rename", "reset",
		"resize", "search", "select", "set", "show", "skip", "split",
		"step", "switch", "undo", "unlock", "watch", "connect",
		"disconnect", "read", "receive", "send", "write", "backup",
		"checkpoint", "compare", "compress", "convert", "convertfrom",
		"convertto", "dismount", "edit", "expand", "export", "group",
		"import", "initialize", "limit", "merge", "mount", "out",
		"publish", "restore", "save", "sync", "unpublish", "update",
		"approve", "assert", "complete", "confirm", "deny", "disable",
		"enable", "install", "invoke", "register", "request", "restart",
		"resume", "start", "stop", "submit", "suspend", "uninstall",
		"unregister", "wait", "debug", "measure", "ping", "repair",
		"resolve", "test", "trace", "use", "block", "grant", "protect",
		"revoke", "unblock", "unprotect", NULL
	};
	uint64_t i;

	for (i = 0; i + 1u < look; i++) {
		uint64_t start;
		unsigned v;

		if (f.p[i] != '-')
			continue;
		/*
		 * BOTH HALVES CAPITALISED, and this is the test that made the
		 * rule usable rather than a nuisance.
		 *
		 * PowerShell is case insensitive, so Get-Item and get-item are
		 * the same call - but a hyphen between two words is also how
		 * English builds a compound, and several approved verbs are
		 * ordinary words: open, use, set, copy, move, format, test,
		 * find, group, split. Measured over 189 documentation and
		 * config files, a case-blind rule claimed three of them on
		 * "open-n...", "use-s..." and the like.
		 *
		 * Real PowerShell writes the canonical capitalisation because
		 * that is how the cmdlets are named and how every example
		 * spells them; prose does not capitalise inside a compound. So
		 * the case carries the distinction, and the cost is a script
		 * written entirely in lower case - which the operators and the
		 * $env: markers above still reach.
		 */
		if (!(f.p[i + 1u] >= 'A' && f.p[i + 1u] <= 'Z'))
			continue;

		/* Back over the word in front of the hyphen. */
		start = i;
		while (start > 0) {
			uint8_t c = f.p[start - 1u];

			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
				break;
			start--;
		}
		if (start == i)
			continue;                  /* "-Foo", a switch */
		if (!(f.p[start] >= 'A' && f.p[start] <= 'Z'))
			continue;
		if (start > 0 && psh_ident(f.p[start - 1u]))
			continue;                  /* inside a longer token */

		for (v = 0; verb[v]; v++)
			if (kof_txt_tag_at(f, start, verb[v],
					   (uint32_t)strlen(verb[v])) &&
			    start + strlen(verb[v]) == i)
				return 1;
	}
	return 0;
}

/*
 * WHAT AN UNTAGGED SCRIPT IS, IN ONE PASS RATHER THAN TWENTY-NINE.
 *
 * These markers were three NUL-terminated lists walked in order, each name
 * handed to kof_txt_has - and that is a full walk of `look` bytes apiece. So
 * deciding the language of a file with no tag read the file twenty-nine times.
 *
 * Measured with callgrind over 4000 small objects (23 MB): those calls were
 * 810 million instructions, 27.4 per cent of the whole scan, against 3 per
 * cent for the engine's own matcher. On this shape of work the PARSER is the
 * cost and the scan is not.
 *
 * WHY ONE PASS IS THE SAME ANSWER. Every name in a list returns the same kind
 * and the lists are tried in order, so the result depends only on which LIST
 * has a name present - never on which name, and never on where. The presences
 * are collected in one walk and the three tests afterwards are the three the
 * lists were.
 *
 * THE EARLY RETURN SURVIVES FOR THE FIRST LIST ONLY. PowerShell was asked
 * first and returned at once; it still does. The other two may not, because a
 * PowerShell operator further down the file outranks a JScript name found
 * before it - which is what asking psh first meant.
 *
 * TL_FIRST says which markers may begin at a byte, so a position that starts
 * none of them costs one indexed load and a test. Both cases of every letter
 * are listed, because kof_txt_tag_at folds and this has to agree with it.
 *
 * The table is GENERATED from the lists rather than typed beside them, and the
 * result was checked against the twenty-nine-walk form over 250,000 generated
 * files at every value of `look`.
 *
 * THE LISTS ARE UNCHANGED, and so are the reasons they read as they do:
 *
 *   iex( and iex (  - the aliases a one-liner uses instead of a cmdlet. Three
 *                     letters on their own occur inside words, so the bracket
 *                     is part of the marker.
 *
 *   the -eq family  - the comparison operators, which catch a script that
 *                     defines functions and calls no cmdlet at all; two of the
 *                     four the cmdlet rule missed are exactly that shape.
 *                     Spaces on BOTH sides: "-eq" alone is inside "req-", and
 *                     " -eq " is not a construction English has.
 *
 *   JScript before  - they share the scripting host and not its spelling.
 *   VBScript          Both reach WScript.Shell, so "wscript." cannot decide
 *                     between them; ActiveXObject is JScript's constructor and
 *                     CreateObject is VBScript's, and only one appears in any
 *                     given file. Asking the unambiguous one first is what
 *                     makes the shared marker safe to keep - measured, a .js
 *                     reading new ActiveXObject("WScript.Shell") was called
 *                     VBScript until this order.
 */
/* generated: 29 markers, 3 groups */
static const struct kof_txt_tag TL_TAG[29] = {
	{ "[cmdletbinding", 14, 0 },
	{ "$psversiontable", 15, 0 },
	{ "$env:", 5, 0 },
	{ "-encodedcommand", 15, 0 },
	{ "-executionpolicy", 16, 0 },
	{ "-noprofile", 10, 0 },
	{ "iex(", 4, 0 },
	{ "iex (", 5, 0 },
	{ " -eq ", 5, 0 },
	{ " -ne ", 5, 0 },
	{ " -lt ", 5, 0 },
	{ " -gt ", 5, 0 },
	{ " -le ", 5, 0 },
	{ " -ge ", 5, 0 },
	{ " -match ", 8, 0 },
	{ " -notmatch ", 11, 0 },
	{ " -like ", 7, 0 },
	{ " -notlike ", 10, 0 },
	{ " -contains ", 11, 0 },
	{ " -replace ", 10, 0 },
	{ " -join ", 7, 0 },
	{ " -split ", 8, 0 },
	{ "activexobject", 13, 1 },
	{ "console.log", 11, 1 },
	{ "end function", 12, 2 },
	{ "end sub", 7, 2 },
	{ "option explicit", 15, 2 },
	{ "createobject(", 13, 2 },
	{ "wscript.", 8, 2 },
};

static const uint32_t TL_FIRST[256] = {
	[' '] = 0x003fff00u,
	['$'] = 0x00000006u,
	['-'] = 0x00000038u,
	['A'] = 0x00400000u,
	['C'] = 0x08800000u,
	['E'] = 0x03000000u,
	['I'] = 0x000000c0u,
	['O'] = 0x04000000u,
	['W'] = 0x10000000u,
	['['] = 0x00000001u,
	['a'] = 0x00400000u,
	['c'] = 0x08800000u,
	['e'] = 0x03000000u,
	['i'] = 0x000000c0u,
	['o'] = 0x04000000u,
	['w'] = 0x10000000u,
};
#define TL_G0 0x003fffffu   /* KOF_SCRIPT_PSH */
#define TL_G1 0x00c00000u   /* KOF_SCRIPT_JS */
#define TL_G2 0x1f000000u   /* KOF_SCRIPT_VBS */

/*
 * ENTRIES 8..13 ARE THE OPERATORS POSIX `test` ALSO SPELLS - AND ONLY THOSE.
 *
 * "-eq", "-ne", "-lt", "-gt", "-le", "-ge" are PowerShell's comparisons and
 * they are equally `[ "$n" -lt 10 ]`, which is every shell script ever
 * written. One of them decided the language outright, and kof_script_norm then
 * rewrote a `#!/bin/sh` file under PowerShell's whitespace rule, where space
 * between tokens means nothing: `case "$ARCH" in` became `case"$ARCH"in`.
 * script_norm.h (removed with the lexers' form) named that exact trap at the top of its file - "ls -la" and
 * "ls-la" are different commands.
 *
 * DEMANDING TWO OF THEM WAS TRIED HERE AND IS WRONG. tests/unit/script_tagless.c
 * pins a real shape that has exactly one: a PowerShell file that defines
 * functions, calls no cmdlet, and is recognised by "-eq" alone. Two of the
 * shipped scripts are that shape, and the test says so.
 *
 * SO IT IS RESOLVED IN TWO PLACES INSTEAD, neither of them a count.
 *
 *   WHERE THE FILE SAYS. A shebang is the author writing the language down,
 *   and find_tag now reports whether its answer was a DECLARATION or an
 *   inference, so an inference cannot overrule one.
 *   WHERE THE SYNTAX SAYS. With no shebang, shell_test_operator asks whether
 *   the operator is an argument to `[` or `test`, which is the only way shell
 *   spells it and never how PowerShell does.
 */
/*
 * SIX, NOT FOURTEEN, AND THE DIFFERENCE IS EVIDENCE THROWN AWAY.
 *
 * This mask started as every space-initial entry - 8 through 21, the whole of
 * TL_FIRST[' '] - which swept in "-match", "-notmatch", "-like", "-notlike",
 * "-contains", "-replace", "-join" and "-split". POSIX `test` spells none of
 * those: there is no shell in which `[ "$a" -replace "$b" ]` means anything,
 * so there was never a collision to resolve for them, and suppressing them
 * threw away eight unambiguous PowerShell tells to answer a question about
 * six. A file whose only PowerShell evidence was `-match` inside brackets
 * came back unrecognised instead of PowerShell.
 *
 * The six below are the real overlap and the only ones shell_test_operator
 * has anything to say about.
 */
#define TL_GSH 0x00003f00u  /* entries 8..13: shared with POSIX test */

/*
 * IS THIS ONE OF `test`'S OPERATORS RATHER THAN POWERSHELL'S?
 *
 * The six comparisons at entries 8..13 belong to both languages, and the
 * shebang settles it wherever there is one - see find_tag's `guessed`. Where
 * there is none, this is what separates them, and it is one local look rather
 * than a parser:
 *
 *   IN SHELL THE OPERATOR IS AN ARGUMENT TO A COMMAND. `[ "$n" -lt 10 ]` and
 *   `test "$n" -lt 10` are the only two ways to write it, and both put a `[`
 *   or the word `test` at the start of the command. So the bytes before the
 *   operator, back to the nearest thing that begins a command, are searched
 *   for exactly those two.
 *   IN POWERSHELL THERE IS NO SUCH WORD. `if ($a -eq $null)` opens with `(`,
 *   and `$a -eq $b` opens with a variable; neither reaches a `[` that is not
 *   a type literal, and a type literal is `[string]` - closed before the
 *   operator, so it is not what this finds.
 *
 * BOUNDED AT 64 BYTES, which is longer than any `[ ... -lt` that means
 * anything and short enough that this cannot become a scan. Stops at a newline
 * or a `;` because those end a command, so a `[` on the line above is not this
 * command's.
 */
#define SH_TEST_LOOK 64u

static int shell_test_operator(kof_buf f, uint64_t at)
{
	uint64_t i = at, stop = at > SH_TEST_LOOK ? at - SH_TEST_LOOK : 0;

	while (i > stop) {
		uint8_t c = f.p[--i];

		if (c == '\n' || c == ';' || c == '&' || c == '|')
			return 0;              /* a previous command's */
		/*
		 * A SPACE AFTER IT, BECAUSE SHELL'S `[` IS A COMMAND AND
		 * POWERSHELL'S IS NOT.
		 *
		 * `[ "$n" -lt 10 ]` is the command named `[`, so a separator
		 * follows it the way one follows any command. `[int]$a -eq 5`
		 * is a type literal and the name runs straight on from the
		 * bracket. Without this test that cast read as a shell test and
		 * a PowerShell file with no cmdlet in it came back
		 * unrecognised - measured on `if ([int]$a -eq 5) { $b = 1 }`.
		 *
		 * `[[` is bash's own, and it is the same rule one character
		 * along.
		 */
		if (c == '[' && i + 1u < f.n &&
		    (f.p[i + 1] == ' ' || f.p[i + 1] == '[' ||
		     f.p[i + 1] == '\t'))
			return 1;
		/* `test` as a word: the four letters with a space after them
		 * and nothing but a delimiter before. */
		if (c == 't' && i + 5u <= f.n &&
		    f.p[i + 1] == 'e' && f.p[i + 2] == 's' &&
		    f.p[i + 3] == 't' && f.p[i + 4] == ' ' &&
		    (i == 0 || f.p[i - 1] == ' ' || f.p[i - 1] == '\n' ||
		     f.p[i - 1] == ';' || f.p[i - 1] == '\t'))
			return 1;
	}
	return 0;
}

/* A `test` operator is not evidence of PowerShell - see shell_test_operator - so a match that is one is not recorded either: it said
 * nothing, and must not count towards anything later. */
static const struct kof_txt_tags TL_TAGS = { .tag = TL_TAG, .n = sizeof TL_TAG / sizeof TL_TAG[0], .first = TL_FIRST, .veto_mask = TL_GSH,
					      .veto = shell_test_operator };

/*
 * JAVASCRIPT BY ITS SHAPE (island package, 2026-11-14). The markers above find a Windows-host script (ActiveXObject, console.log); a web
 * bundle has neither, and 527 of the 581 .js files of the survey (WordPress 6.8: 574 .js, plus the MalwareLab ones) came back
 * unrecognised - no script, no lexer, no function table, no similarity unit. Asked LAST, after every marker of the other languages and
 * psh's cmdlet shape, so no file that had a kind changes it; only one that had none may become javascript. Both of two facts:
 *   SHAPE    the language's own function syntax: the word `function` followed by an optional name and "(" (ECMA-262 15.2), or an arrow
 *            "=>" after ")" or a name and before "{", "(", a name or a quote (15.3). C, C++, java, python, shell, css and prose write
 *            neither (java's lambda is "->", c#'s "=>" is vetoed below).
 *   MARKER   one token of the browser or node runtime or of the language's own operators: "use strict", document., window.,
 *            module.exports, require(, .prototype., typeof, "===", "!==", addEventListener(, JSON., this.
 *   VETO     a c# or c/c++ file ("using System", "#include", "#define", "#ifndef") or an xml document ("<?xml"), which may write all of
 *            the above in its code, its comments or its strings. Not "namespace ": 88 of the corpus' .js write it in their jsdoc.
 * MEASURED (2026-11-14, agent-measured, scratch sniff over the survey corpus and 4439 negatives - this tree's .c .h .py .md .txt .mk,
 * /usr/share/doc, /etc, /usr/share .css .json .xml .java .cs .ts): the corpus' .js recognised as javascript 48 -> 567 of 581 (5 of the
 * rest are php under a .js name and are php, 9 write no marker), no other file of the corpus changed its kind; without the veto 6
 * negatives became javascript (5 c sources of this tree that hold javascript in strings and comments, a docbook xml), with it 0.
 */
static int js_word(kof_buf f, uint64_t i, uint64_t look, const char *w)
{
	uint64_t l = strlen(w);

	return i + l <= look && !memcmp(f.p + i, w, (size_t)l) && (i == 0 || !(kof_is_alnum(f.p[i - 1u]) || f.p[i - 1u] == '_' ||
										     f.p[i - 1u] == '$' || f.p[i - 1u] == '.')) &&
	       (i + l == look || !(kof_is_alnum(f.p[i + l]) || f.p[i + l] == '_' || f.p[i + l] == '$'));
}

static uint64_t js_ws(kof_buf f, uint64_t i, uint64_t look)
{
	while (i < look && (f.p[i] == ' ' || f.p[i] == '\t' || f.p[i] == '\r' || f.p[i] == '\n'))
		i++;
	return i;
}

static int js_ident(uint8_t c)
{
	return kof_is_alnum(c) || c == '_' || c == '$';
}

static int js_shape(kof_buf f, uint64_t look)
{
	static const char *const marker[] = { "\"use strict\"", "'use strict'", "document.", "window.", "module.exports", "require(",
					      ".prototype.", "typeof ", "===", "!==", "addEventListener(", "JSON.", "this.", NULL };
	static const char *const veto[] = { "using System", "#include", "#define", "#ifndef", "<?xml", NULL };
	uint64_t i;
	int shape = 0, mark = 0, m;

	for (m = 0; veto[m]; m++)
		if (kof_txt_find(f, 0, look, veto[m], (uint32_t)strlen(veto[m])) != KOF_TXT_NONE)
			return 0;
	for (i = 0; i < look && !(shape && mark); i++) {
		uint8_t c = f.p[i];

		if (!shape && c == 'f' && js_word(f, i, look, "function")) {
			uint64_t j = js_ws(f, i + 8u, look);

			if (j < look && f.p[j] == '*')
				j = js_ws(f, j + 1u, look);
			while (j < look && js_ident(f.p[j]))
				j++;
			j = js_ws(f, j, look);
			shape = j < look && f.p[j] == '(';
		} else if (!shape && c == '=' && i + 1u < look && f.p[i + 1u] == '>' && i > 0) {
			uint64_t b = i, a = js_ws(f, i + 2u, look);

			while (b > 0 && (f.p[b - 1u] == ' ' || f.p[b - 1u] == '\t'))
				b--;
			shape = b > 0 && (f.p[b - 1u] == ')' || js_ident(f.p[b - 1u])) && a < look &&
				(f.p[a] == '{' || f.p[a] == '(' || js_ident(f.p[a]) || f.p[a] == '"' || f.p[a] == '\'' || f.p[a] == '`');
		}
		for (m = 0; !mark && marker[m]; m++)
			mark = f.p[i] == (uint8_t)marker[m][0] && i + strlen(marker[m]) <= look && !memcmp(f.p + i, marker[m], strlen(marker[m]));
	}
	return shape && mark;
}

/* KNOWN DEFECT SNIFF-2 (2026-11-22, M) [sev H]: find_tag (kof_svr_find_tag, before this function: "<%") and kof_txt_tags_seen, psh_cmdlet, js_shape read words ANYWHERE in the window, including inside another language's strings and comments, so the first foreign word decides.
 * Trigger: a Python file that holds "function "/"var "/"=>", "Set-ExecutionPolicy", "<%" or "<script>" in a string (14 of 676 .py: 7 typed JS, 3 PowerShell, 2 VBScript, 2 server-page, 1 markup JS). Effect: the wrong lexer and rules.
 * Reproducer: kofexaminer on samples/py/03735_27ae1a47dcf83b27f2dca1500cfa6f17.py (PowerShell) and samples/py/02472_17215609e2452686318e2a3c68714dd6.py (server-page), same directory as SNIFF-1.
 * Fix: score each candidate language by the share of the window its own lexer reads as code (the way kof_script_is_code_at asks) and keep the best, instead of the first word match. */
static uint8_t tagless_kind(kof_buf f, uint64_t look)
{
	int psh;
	uint32_t seen = kof_txt_tags_seen(f, look, &TL_TAGS, &psh);

	if (psh)
		return KOF_SCRIPT_PSH;
	if (seen & TL_G1)
		return KOF_SCRIPT_JS;
	if (seen & TL_G2)
		return KOF_SCRIPT_VBS;
	/*
	 * LAST, because it is the broadest of the tests and the other two
	 * languages do not have cmdlets. Asking it first would let a
	 * PowerShell verb inside a JScript string decide the file.
	 */
	if (psh_cmdlet(f, look))
		return KOF_SCRIPT_PSH;
	/* LAST of all: only a text no other rule claimed (js_shape says why and what it reads) */
	if (js_shape(f, look))
		return KOF_SCRIPT_JS;
	/* KNOWN DEFECT SNIFF-1 (2026-11-22, M) [sev H]: a script with no shebang and no tag is typed only as PowerShell, JS or VBScript here; there is no Python or shell row, so it is "unrecognised".
	 * Trigger: a .py with no "#!" (640 of 676 sampled clean and malicious .py), or a .sh with no "#!" (13 of 48). Effect: no script lexer, no islands, no script rule and no obfuscation score for the file.
	 * Reproducer: kofexaminer on /mnt/games/normtest/sniff_repro_samples/py/00005_1d4963853eea6f10868af512468f60be.py (a Mirai payload builder): "format unrecognised".
	 * Fix: add Python and shell rows to the tagless inference, read through the language's own lexer (kgenome_textual_lex) for code tokens, not by words anywhere in the text. */
	return KOF_SCRIPT_ANY;
}

/*
 * `guess` says whether the tagless inference below may run. It is the one reader that walks the whole window (a third of the instructions of a shell script's
 * parse, callgrind over 297 scripts), and its answer is an INFERENCE that a shebang naming an interpreter always overrules (script_build: "a shebang outranks a
 * guess"), so a caller that has such a shebang passes 0 and the walk is not made: the tag it would have reported as guessed is the tag script_build then throws away.
 */
static uint64_t find_tag(kof_buf f, uint64_t look, uint8_t *kind,
			 uint32_t *taglen, uint32_t *headlen, int *fam,
			 int *guessed, int guess)
{
	uint64_t php, svr;
	uint32_t pl = 0, sl = 0, sh = 0;

	*fam = FAM_NONE;
	*headlen = 0;

	php = kof_php_find_tag(f, look, &pl);
	svr = kof_svr_find_tag(f, look, &sl, &sh);
	/*
	 * WHICHEVER COMES FIRST, because a file is opened by one language and
	 * the other marker is then content. A jsp that prints the string
	 * "<?php" in its markup is a jsp; asking php first would have made it a
	 * php file with a body of Java.
	 */
	if (php != (uint64_t)-1 && (svr == (uint64_t)-1 || php <= svr)) {
		*kind = KOF_SCRIPT_PHP;
		*taglen = pl;
		/* "<?php" opens a block of code, so it has no header at all -
		 * see KOF_SCAN_SCRIPT_HEADER. */
		*fam = FAM_PHP;
		return php;
	}
	if (svr != (uint64_t)-1) {
		*kind = kof_svr_kind(f, look);
		*taglen = sl;
		*headlen = sh;
		*fam = FAM_SVR;
		return svr;
	}

	/*
	 * COLDFUSION, whose tags ARE its statements - see cfm_parse.h.
	 *
	 * This used to name six tags by hand and report three bytes, which is
	 * neither the tag nor a header: "<cf" is the opening of a statement, so
	 * there is nothing to call a header and the tag is the whole of what
	 * named the language. The list is gone too - any "<cf" followed by a
	 * name is one of the language's tags, and the six that were written out
	 * were the six somebody happened to think of.
	 */
	{
		uint32_t cl = 0;
		uint64_t cf = kof_cfm_find_tag(f, look, &cl);

		if (cf != (uint64_t)-1) {
			*kind = KOF_SCRIPT_CFM;
			*taglen = cl;
			*fam = FAM_CFM;
			return cf;
		}
	}
	/*
	 * A BATCH FILE HAS NO TAG, and "@echo off" is the nearest thing: it is
	 * the first line of most of them and is not a construct in any of the
	 * other languages here. Only near the start, where a first line is.
	 */
	if (kof_txt_has(f, look < 256u ? look : 256u, "@echo off")) {
		*kind = KOF_SCRIPT_BAT; *taglen = 0u; return 0;
	}
	/*
	 * A DOCUMENT WITH <script> IN IT AND NO SERVER TAG ABOVE.
	 *
	 * Reached only after php, the server pages and ColdFusion have all
	 * declined, and that order is the whole of the reasoning: a page with
	 * "<%" is served, so its client-side javascript is markup the server
	 * copies out - which is what svrpage_parse.c says where it skips a
	 * <script> without runat. A document with NO server tag is not being
	 * served by anything, so its <script> body is not being copied
	 * anywhere; it is the program. An .hta is an html file whose only
	 * purpose is to run one, and a .wsf is xml around the same thing.
	 *
	 * Returns 0 rather than the tag's offset, because the document OPENS
	 * as markup - the islands carve the code out of it, and a header would
	 * claim the <html> above the first script as something it is not.
	 */
	if (mk_has_script(f, look)) {
		*kind = kof_html_script_kind(f, look);
		*taglen = 0u;
		*fam = FAM_HTML;
		return 0;
	}
	if (guess) {
		uint8_t k = tagless_kind(f, look);

		if (k != KOF_SCRIPT_ANY) {
			/*
			 * AND THIS ONE IS AN INFERENCE, NOT A DECLARATION.
			 *
			 * Everything above found something the file SAYS -
			 * "<?php", "<%", "<cf", "<script>", "@echo off". This
			 * read scattered keywords and concluded. Both arrive
			 * here the same way, so the caller could not tell them
			 * apart, and a guess was allowed to overrule a shebang
			 * - which is the author writing the language down.
			 */
			*kind = k; *taglen = 0u;
			if (guessed)
				*guessed = 1;
			return 0;
		}
	}
	return (uint64_t)-1;
}

/* Defined below, beside the tables they read - declared here because the
 * sniff runs before the parse and both ask this same question. */
static uint32_t shebang_word(kof_buf f, uint64_t line_end, uint64_t lead,
			     char *out, uint32_t cap);
static uint8_t kind_of_interp(const char *w);

/*
 * DOES LINE ONE NAME AN INTERPRETER, AND WHICH.
 *
 * Two spellings, and the second is a typo that ships.
 *
 *     #!/usr/bin/perl     the shebang
 *     #/usr/bin/perl      the same line with the bang left out
 *
 * The second is not valid to a kernel - nothing execs it - and the file runs
 * anyway, because it is run as `perl file` or sourced, and the author never
 * found out. Two samples in the corpora are written that way and both came
 * back `unrecognised`: not mistyped as some other language, but not claimed as
 * a script at all, so no parse, no regions and no normalised view.
 *
 * THE MISSING BANG IS NOT FORGIVEN BLINDLY. For the real shebang the
 * interpreter may be anything - `#!/usr/bin/awk` names a language this engine
 * has no subtype for, and the file is still a script. For the typo the word
 * has to be one the table KNOWS, because `#` begins a comment in every
 * language here and `#/` with no known interpreter behind it is a comment
 * about a path. Measured over /usr/bin, /usr/lib, /usr/share and /etc: no file
 * begins `#/` at all. Over the three corpora: three do, all three name an
 * interpreter, and the two whose second and third bytes open a C comment are
 * refused by this exact test.
 *
 * A SPACE IS NOT ACCEPTED EITHER. `# /usr/bin/perl` is a comment with a path
 * in it, and the shape that ships has no space. Requiring the slash to touch
 * the `#` is what keeps this from reading prose.
 */
static int shebang_line(kof_buf f, uint64_t look, uint64_t *line_end,
			uint8_t *kind)
{
	char word[64];
	uint64_t e = 0, lead;

	if (f.n < 3u || f.p[0] != '#')
		return 0;
	if (f.p[1] == '!')
		lead = 2u;
	else if (f.p[1] == '/')
		lead = 1u;
	else
		return 0;

	{
		/* The first newline at or after e, or `look` - what the byte
		 * loop answered, found a cache line at a time. */
		const uint8_t *q = (e < look) ? memchr(f.p + e, '\n',
						       (size_t)(look - e))
					      : NULL;

		e = q ? (uint64_t)(q - f.p) : look;
	}
	*line_end = e;
	*kind = KOF_SCRIPT_ANY;
	if (shebang_word(f, e, lead, word, (uint32_t)sizeof word))
		*kind = kind_of_interp(word);
	/* The typo has to earn it; the real thing does not. */
	return lead == 2u || *kind != KOF_SCRIPT_ANY;
}

/*
 * TODO(owner) 2026-11-22, THE SNIFF IS A PER-FILE ANSWER AND SHOULD BE PER-REGION (owner, design to do later; see SNIFF-1/SNIFF-2 at tagless_kind).
 *   Rejected, with the owner's reasons: (a) the file extension - a web server runs a file by its configuration, not by the interpreter's rule, the list of
 *   accepted extensions is open and undocumented (.php5, .phtml...), and one name cannot say what is embedded; (b) libmagic-style patterns (regex is slow,
 *   "import" has two forms and may sit anywhere, every python-ish syntax matches); (c) trying lexers in order and keeping the first that reads the text (it
 *   answers the order, not the content).
 *   Direction (coordinator's proposal, not measured): ask "which region is code of which language", not "which language is the file". Every candidate lexer
 *   reads the window with ONE measure (contradictions it finds itself: unterminated string or comment, unbalanced blocks, bytes outside the language), the
 *   decision uses CODE tokens only (a payload inside a string is one string token of the host), a close score answers "uncertain" with the candidates, and
 *   the answer is the same in any candidate order. A script embedded without a tag (a long string, a heredoc) becomes a candidate ISLAND sniffed on its own,
 *   cut and named only - never decoded here (scoring and deobfuscation come later, owner's order). Code appended with no syntactic border has no method yet.
 *   Gate: confusion matrix on the sniff_repro_samples set and real droppers with embedded payloads; cost per file.
 */
/*
 * THE SNIFF, AND WHAT IT FOUND KEPT FOR THE PARSE.
 *
 * A script is accepted by what find_tag reads from its first SCRIPT_LOOK bytes,
 * and the parse that follows needs exactly the same answer: it was calling
 * find_tag a second time over the same bytes (24.8 % of the instructions of a
 * set of scripts for the sniff, 32.8 % for the parse's find_tag, callgrind). The
 * engine now asks kof_script_sniff_keep, which fills `keep` with the shebang
 * and the tag it found, and hands the same buffer to kof_script_parse_keep,
 * which finds nothing again. The shebang case stays as it was - the sniff
 * answers from line one and never reads for a tag, so the parse reads once.
 *
 * kof_script_sniff and kof_script_parse remain for the callers that have one
 * without the other (a declared format, a table walked by a test); they call
 * the same two halves.
 */
/* KNOWN DEFECT PLAN-SNIFFENC (2026-12-01, M) [sev M]: kof_script_sniff_keep reads "#!" at offset 0 of the raw bytes only: a UTF-8 BOM before it, or the same text in UTF-16LE, is not a script.
 * Trigger: "\xEF\xBB\xBF#!/bin/sh..." or "\xFF\xFE#\0!\0...". Effect: sniff 0, kind 0: no script lexer, islands, rule or score for the file.
 * Reproducer: tests/unit/plan/plan_pipeline.c rows PLAN-4.1, PLAN-4.6. Fix: skip a BOM, and read UTF-16 text through a narrowed view, before the "#!" test */
int kof_script_sniff_keep(kof_buf file, void *keep)
{
	struct kof_script_found *f = keep;
	uint64_t look;

	memset(f, 0, sizeof *f);
	f->kind = KOF_SCRIPT_ANY;
	f->fam = FAM_NONE;
	if (!file.p || file.n < 3u)
		return 0;
	look = file.n < SCRIPT_LOOK ? file.n : SCRIPT_LOOK;

	/*
	 * A "#!" ONLY AT OFFSET ZERO. That is where the kernel looks, so it is
	 * the only place it means anything; "#!" further in is a comment.
	 */
	f->sheb = (uint8_t)shebang_line(file, look, &f->sheb_end, &f->sheb_kind);
	if (f->sheb)
		return looks_like_text(file, f->sheb_end);

	f->tag = find_tag(file, look, &f->kind, &f->tl, &f->hl, &f->fam,
			  &f->guessed, 1);
	f->have_tag = 1;
	return f->tag != (uint64_t)-1 && looks_like_text(file, f->tag + f->tl);
}

/*
 * A SCRIPT THAT IS A VARIABLE'S DATA: only a shebang that NAMES a language (embed-sniff-1: 138398 offsets
 * accepted in data, 21 real, and those 21 are exactly the ones whose first line names an
 * interpreter; "#!" with no interpreter we know accepted 6 of 15226 binaries). The cheap two bytes are
 * tested before the row's sniff, which costs 0.5 us at 256 bytes. The extent is the C string it sits
 * in - up to the first NUL - when one comes within the allowance; otherwise 0.
 */
int kof_script_embedded(kof_buf f, uint64_t *extent, uint64_t *work)
{
	struct kof_script_found found;
	const uint8_t *z;
	uint64_t look;

	*extent = 0;
	if (f.n < 3u || f.p[0] != '#' || f.p[1] != '!')
		return 0;
	if (!kof_script_sniff_keep(f, &found) || !found.sheb || found.sheb_kind == KOF_SCRIPT_ANY)
		return 0;
	look = f.n < *work ? f.n : *work;
	*work -= look < *work ? look : *work;
	z = memchr(f.p, 0, (size_t)look);
	if (z)
		*extent = (uint64_t)(z - f.p);
	return 1;
}

int kof_script_sniff(kof_buf file)
{
	struct kof_script_found f;

	return kof_script_sniff_keep(file, &f);
}

/*
 * The last path component of the shebang's first word, and the word after it
 * when that word is "env".
 *
 *     #!/bin/sh              -> sh
 *     #!/usr/bin/python3     -> python3
 *     #!/usr/bin/env perl    -> perl
 *
 * `env` is not a special case bolted on: it is how a portable script names an
 * interpreter, so a reader that stopped at the first word would answer "env"
 * for a large share of real scripts.
 */
static uint32_t shebang_word(kof_buf f, uint64_t line_end, uint64_t lead,
			     char *out, uint32_t cap)
{
	uint64_t i = lead, start, end;
	uint32_t n = 0;
	int taken_env = 0;

again:
	while (i < line_end && (f.p[i] == ' ' || f.p[i] == '\t'))
		i++;
	start = i;
	while (i < line_end && f.p[i] != ' ' && f.p[i] != '\t' &&
	       f.p[i] != '\r')
		i++;
	end = i;
	if (end == start)
		return 0;
	/* The last path component. */
	{
		uint64_t k = end;

		while (k > start && f.p[k - 1u] != '/')
			k--;
		start = k;
	}
	n = 0;
	while (start + n < end && n + 1u < cap) {
		out[n] = (char)f.p[start + n];
		n++;
	}
	out[n] = 0;
	/* "env python3" - the interpreter is the NEXT word. Once only, so a
	 * pathological "env env env" cannot loop. */
	if (!taken_env && !strcmp(out, "env")) {
		taken_env = 1;
		goto again;
	}
	return n;
}

/* An interpreter name to a kind. Version suffixes are stripped by comparing a
 * prefix, because python3, python3.11 and perl5 are all the same answer. */
static uint8_t kind_of_interp(const char *w)
{
	static const struct { const char *word; uint8_t kind; int prefix; } t[] = {
		{ "sh",         KOF_SCRIPT_SHELL,       0 },
		{ "bash",       KOF_SCRIPT_SHELL,       0 },
		{ "dash",       KOF_SCRIPT_SHELL,       0 },
		{ "ksh",        KOF_SCRIPT_SHELL,       1 },
		{ "zsh",        KOF_SCRIPT_SHELL,       0 },
		{ "ash",        KOF_SCRIPT_SHELL,       0 },
		{ "busybox",    KOF_SCRIPT_SHELL,       0 },
		{ "python",     KOF_SCRIPT_PYTHON,      1 },
		{ "perl",       KOF_SCRIPT_PERL,        1 },
		{ "ruby",       KOF_SCRIPT_RUBY,        1 },
		{ "node",       KOF_SCRIPT_JS,      1 },
		{ "php",        KOF_SCRIPT_PHP,         1 },
		{ "lua",        KOF_SCRIPT_LUA,         1 },
		{ "tclsh",      KOF_SCRIPT_TCL,         1 },
		{ "wish",       KOF_SCRIPT_TCL,         1 },
		{ "expect",     KOF_SCRIPT_TCL,         0 },
		{ "pwsh",       KOF_SCRIPT_PSH,  1 },
		{ "powershell", KOF_SCRIPT_PSH,  1 }
	};
	unsigned i;

	for (i = 0; i < sizeof t / sizeof t[0]; i++) {
		size_t l = strlen(t[i].word);

		if (t[i].prefix ? !strncmp(w, t[i].word, l)
				: !strcmp(w, t[i].word))
			return t[i].kind;
	}
	return KOF_SCRIPT_ANY;
}

static int script_build(kof_buf file, struct kof_script_info *info,
			struct kof_obj_ctx *ctx, struct kof_script_found *f)
{
	uint64_t look, tag;
	int obj_fam = FAM_NONE;
	/* THE KIND, detected here (the step after the sniff) and written ONCE, to ctx->subtype below: the parse view no longer keeps a
	 * second copy (PIPE-36b, fixed 2026-12-06: kof_script_info.kind removed, owner "không copy sang. ABI đổi được"). */
	uint8_t lang = KOF_SCRIPT_ANY;

	memset(info, 0, sizeof *info);

	if (!file.p || !file.n)
		return 0;
	look = file.n < SCRIPT_LOOK ? file.n : SCRIPT_LOOK;

	if (f->sheb) {
		lang = f->sheb_kind;
		info->from_shebang = 1;
		info->tag_off = 0;
		info->tag_len = (uint32_t)f->sheb_end;
		info->head_len = (uint32_t)f->sheb_end;
	}

	/*
	 * THE TAG WINS OVER THE SHEBANG WHEN THE TAG IS CODE, and only in this
	 * direction.
	 *
	 * "#!/usr/bin/env php" and a "<?php" tag agree. What does not agree is
	 * a wrapper - a shell script that cats a PHP payload - and there the
	 * shebang is about the wrapper while the tag is about the bytes a rule
	 * would match. The bytes win.
	 *
	 * THE BYTES, THOUGH - NOT THE MENTION. Written without the test below,
	 * this typed any file that TALKS ABOUT php as php: ttc.py is a python
	 * tool that builds a web shell, and its "<?php" is inside a python
	 * string it will one day print. Typed from that tag, the file came out
	 * Script/PHP, php rules ran on python, and one of them matched the
	 * payload template the tool was printing. The detection was right about
	 * the file by luck and wrong about everything it said, and the subtype
	 * axis - the thing that keeps a php rule off a python file - had been
	 * handed the answer backwards.
	 *
	 * So the tag has to be code in the language the SHEBANG named, which is
	 * the only language known at this point and the only one whose string
	 * and comment syntax can be applied. Where there is no table at all the
	 * answer is "cannot tell", and the tag wins as it did before.
	 *
	 * WHAT THAT DOES TO THE WRAPPER, measured on both spellings of it:
	 *
	 *     #!/bin/sh              cat > x.php <<EOF ... <?php ...
	 *          -> php, as before. A heredoc has no closing TOKEN, so sh's
	 *             row carries no ml_close for it and the body reads as
	 *             code, which is what a heredoc body is here.
	 *
	 *     #!/bin/sh              echo "<?php ..." > x.php
	 *          -> shell, where it used to be php. The file IS a shell
	 *             script and the php is one string in it, so this is the
	 *             honest answer and the same one the python case wanted.
	 *             It costs a php rule that declares a subtype its shot at
	 *             the dropped payload; a rule that declares none still
	 *             sees the bytes, which is the trade this axis always
	 *             makes - see kof_module_precond.
	 *
	 * Only against a shebang. A file with no shebang has no language to be
	 * read in, and its tag is the only thing that names one.
	 */
	{
		uint8_t kind;
		uint32_t tl, hl;
		int fam, guessed;

		if (!f->have_tag)
			f->tag = find_tag(file, look, &f->kind, &f->tl, &f->hl,
					  &f->fam, &f->guessed,
					  !(f->sheb && f->sheb_kind != KOF_SCRIPT_ANY));
		f->have_tag = 1;
		tag = f->tag;
		kind = f->kind; tl = f->tl; hl = f->hl;
		fam = f->fam; guessed = f->guessed;
		/*
		 * A SHEBANG OUTRANKS A GUESS, always. The test below asks
		 * whether a DECLARED tag sits in code, which is the right
		 * question for "<?php" inside a shell wrapper - a real polyglot.
		 * It is the wrong question for an inference: scattered keywords
		 * are in code by construction, so the check passed and the
		 * guess won.
		 *
		 * AND IT OUTRANKS A TAG THAT NAMES NOTHING, for the same
		 * reason one more step along.
		 *
		 * kof_svr_find_tag is allowed to answer KOF_SCRIPT_ANY: a page
		 * that opens with a bare "<%" really is one of three languages
		 * and there is no way to say which. That is an honest answer
		 * about a page and it is not a claim about a file that already
		 * said what it is. Taken as one, it OVERWROTE the shebang's
		 * kind with "cannot tell":
		 *
		 *     gzexe_scp - "#!/bin/sh", then 42 KB of gzip - holds the
		 *     two bytes "<%" by accident 13063 bytes in, where every
		 *     byte is compressed data. The tag was accepted, the file
		 *     stopped being Script/Shell, and 42 KB of deflate output
		 *     was carved into markup islands. Six of the seven files
		 *     in these corpora whose shebang the engine did not honour
		 *     are that shape; truncated before the accident, the same
		 *     file reads Shell.
		 *
		 * A bare "<%" cannot beat "#!/bin/sh" even when it IS code:
		 * the second test below asks whether the tag sits in code and
		 * binary garbage passes it, because nothing in it is a shell
		 * string or a shell comment. So the answer is not a better
		 * code test, it is that a tag naming no language has nothing
		 * to say to a file whose language is written on line one.
		 */
		if (tag != (uint64_t)-1 && info->from_shebang &&
		    lang != KOF_SCRIPT_ANY &&
		    (guessed || kind == KOF_SCRIPT_ANY))
			tag = (uint64_t)-1;
		if (tag != (uint64_t)-1 && info->from_shebang &&
		    lang != KOF_SCRIPT_ANY && lang != kind &&
		    file.n <= 0xffffffffu &&
		    !kof_script_is_code_at(lang, file.p,
					   (uint32_t)file.n, (uint32_t)tag))
			tag = (uint64_t)-1;
		if (tag != (uint64_t)-1) {
			/*
			 * THE FAMILY BELONGS TO A TAG THAT WAS ACCEPTED, and
			 * it used to be taken the moment one was FOUND.
			 *
			 * `obj_fam = fam` sat directly under find_tag, above
			 * every test that can throw the tag away. So a tag
			 * this file then refused - an inference beaten by a
			 * shebang, a tag naming no language, a "<?php" the
			 * shell lexer says is not code - left its family
			 * behind anyway, and ctx->subfamily carried it out.
			 *
			 * kof_module_precond declines a module whose declared
			 * subtypes all sit in another family, and that test is
			 * right: a page opening with a bare "<%" is not php,
			 * whatever else it is. Fed a family from a REJECTED
			 * tag it does the opposite of its job. A shell dropper
			 * carrying a base64 PHP payload decodes to text whose
			 * quoting no longer balances, so "<?php" turns up at
			 * what reads as shell top level: the tag was refused
			 * and the subtype stayed KOF_SCRIPT_SHELL - the engine
			 * had the language right - while the family went to
			 * php and every shell rule was declined on the object
			 * that finally held the evidence.
			 *
			 * Set here, where the tag has survived everything that
			 * could reject it, so the family and the kind are two
			 * answers from ONE decision rather than two decisions.
			 */
			obj_fam = fam;
			lang = kind;
			if (!info->tag_len) {
				info->tag_off = (uint32_t)tag;
				info->tag_len = tl;
				/*
				 * AND THE HEADER IS THE DIRECTIVE'S ALONE.
				 *
				 * "<%@ ... %>" declares the page and is not
				 * code; "<?php" and a bare "<%" OPEN A BLOCK OF
				 * code, so they belong to the body they open -
				 * see KOF_SCAN_SCRIPT_HEADER, and
				 * kof_svr_find_tag for what calling a bare "<%"
				 * a header did to the first block of a page.
				 */
				info->head_len = hl;
			}
			/*
			 * BOTH FAMILIES HAVE ISLANDS, and php has them only
			 * when it is a page.
			 *
			 * "<% ... %>" is a page by construction - the syntax
			 * exists to put code inside markup - so its body is
			 * always split. "<?php" is a program in most files and
			 * a page in some, and php_is_page is what tells them
			 * apart: content after a "?>" and nothing else.
			 *
			 * A php program keeps the partition it had, which is
			 * what makes its closing tag a FOOTER; a php page is
			 * split like any other page, and its trailing markup
			 * is markup rather than the end of a program.
			 *
			 * The offsets are 32 bit, so an object that could not
			 * be described by them keeps the simple partition
			 * rather than a truncated split one.
			 */
			if (file.n <= 0xffffffffu) {
				uint64_t from = (uint64_t)info->tag_off +
						info->head_len;

				if (fam == FAM_PHP) {
					if (kof_php_is_page(file, from))
						kof_php_islands(file, from,
								info);
				} else if (fam == FAM_SVR) {
					kof_svr_islands(file, from, kind, info);
				} else if (fam == FAM_CFM) {
					kof_cfm_islands(file, from, info);
				} else if (fam == FAM_HTML) {
					kof_html_islands(file, from, info);
				}
				/*
				 * AND ONE HTML ELEMENT THAT WRAPS CODE IS ONE
				 * BLOCK. A table emitted by a loop is a table,
				 * not five regions - see markup_parse.h for
				 * the two limits that keep it from being the
				 * whole file.
				 */
				/*
				 * THE ELEMENT WALK GOES FIRST, and the order
				 * is the difference between a fragment and a
				 * block.
				 *
				 * The walk absorbs an island only when it sits
				 * on one line - see mk_inline. Joining first
				 * put "<% Next %>", a blank line and "<% For
				 * each %>" into ONE island with a newline in
				 * it, so a pair of loop fragments around a
				 * table read as a block and the rule they were
				 * written for no longer reached them.
				 *
				 * So: absorb the fragments, then join what
				 * survives.
				 */
				/*
				 * AND NOT FOR COLDFUSION, where a one-line
				 * island is not presentation.
				 *
				 * The element walk absorbs an island that sits
				 * on a single line of html, because in a
				 * server page that island is "<?= $row ?>" -
				 * a value being printed. Every CFML statement
				 * is a one-line tag inside html, so the same
				 * rule would absorb <cfexecute> into the
				 * <form> around it and leave the page with no
				 * code at all.
				 */
				if (fam != FAM_CFM)
					kof_markup_merge(file, from, info);
				kof_isl_join_ws(file, from, info);
			}
		}
	}

	/* obj_size is the PARSER's to set - see any other collector. Leaving it
	 * zero made both regions come back empty, because the body is
	 * [tag_len, obj_size) and every parser's resolver measures against it. */
	ctx->obj_size = file.n;
	ctx->format = KOF_FMT_SCRIPT;
	ctx->subtype = lang;
	/* A parsed script's code is entered at its tag, or it has no tags: never "code from byte 0", which is what a producer declares
	 * (kof_script_from_code, script_route.h). Set here because a context a tool zeroes would otherwise say 0. */
	ctx->entry_off = KOF_NA;
	/*
	 * THE FAMILY TOO, AND NOT ONLY THE LANGUAGE.
	 *
	 * kof_svr_kind is allowed to answer KOF_SCRIPT_ANY - a page opening
	 * with a bare "<%" and carrying no directive really is one of three
	 * languages and we cannot say which. But `fam` IS known there, and it
	 * says the one thing the kind cannot: whatever this page is, it is not
	 * php, because php's tag is "<?php" and this one is not it.
	 *
	 * That was computed, used to decide the carving, and then dropped -
	 * so a rule declaring KOF_SCRIPT_PHP ran on a server page, because
	 * kof_module_precond saw subtype 0 and subtype 0 never declines.
	 * Reported as Script/Trojan:Weevely on tests/unit/word_modes.c.
	 */
	ctx->subfamily = (uint8_t)obj_fam;
	ctx->file_header = info;
	ctx->resolve_scan = script_resolve_scan;
	return 1;
}

int kof_script_parse_keep(kof_buf file, struct kof_script_info *info,
			  struct kof_obj_ctx *ctx, const void *keep)
{
	struct kof_script_found f = *(const struct kof_script_found *)keep;

	return script_build(file, info, ctx, &f);
}

int kof_script_parse(kof_buf file, struct kof_script_info *info,
		     struct kof_obj_ctx *ctx)
{
	struct kof_script_found f;
	uint64_t look;

	memset(&f, 0, sizeof f);
	f.kind = KOF_SCRIPT_ANY;
	f.fam = FAM_NONE;
	if (file.p && file.n) {
		look = file.n < SCRIPT_LOOK ? file.n : SCRIPT_LOOK;
		f.sheb = (uint8_t)shebang_line(file, look, &f.sheb_end,
					       &f.sheb_kind);
	}
	return script_build(file, info, ctx, &f);
}
