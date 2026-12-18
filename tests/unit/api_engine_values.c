/* STRING is a stream of borrowed values. Drive the scanner with in-memory
 * forms so no parser or database can change which bytes reach the matcher. */
#include "hostile_engine.h"
#include "../../libkofeng/scanners/scan_state.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include "../../libkofeng/databases/pack/diagform.h"
#include "../../libkofeng/databases/pack/dbtables.h"

static struct kof_engine engine;
static struct kof_scanner scanner;
static struct kof_obj_ctx ctx;
static struct kof_diag rules[4];
static uint8_t done, hit, expr;

static struct kof_form *make_form(uint8_t rule, int cross)
{
	static const uint8_t a[] = "alpha", b[] = "beta", c[] = "gamma";
	static const uint8_t across[] = {'a', 0, 'b'};
	struct kof_form *f = kof_form_new();
	struct kof_form_match *m;

	if (!f)
		return NULL;
	if (cross) {
		if (kof_form_add_str(f, KOF_STR_LITERAL, 0, across, sizeof across) != 0)
			goto bad;
	} else if (kof_form_add_str(f, KOF_STR_LITERAL, KOF_STR_ICASE | KOF_STR_TOKEN, a, sizeof a - 1) != 0 ||
	           kof_form_add_str(f, KOF_STR_LITERAL, KOF_STR_FULLWORD, b, sizeof b - 1) != 1 ||
	           kof_form_add_str(f, KOF_STR_LITERAL, 0, c, sizeof c - 1) != 2) {
		goto bad;
	}
	m = kof_form_add_match(f, f->n_str);
	if (!m)
		goto bad;
	m->kind = KOF_FORM_M_FIND;
	m->rule = rule;
	m->mask = KOF_SCAN_STRING;
	m->thresh = rule == KOF_FORM_R_MULTI ? 2 : 0;
	for (unsigned i = 0; i < f->n_str; i++)
		m->arg[m->n++] = (uint8_t)i;
	if (kof_form_add_node(f, KOF_FORM_OP_LEAF, 0, 0) != 0 || kof_form_check(f))
		goto bad;
	return f;
bad:
	kof_form_free(f);
	return NULL;
}

/* fdone, fhit and fexpr are per-object bitmaps. Keep the same scanner,
 * descriptors and marker IDs across objects to catch state leakage. */
static void begin_values(void)
{
	done = hit = expr = 0;
	scanner.cur.present = 0;
	sx_values_begin(&scanner, &ctx);
	CK(sx_string_readers(&scanner) == SX_STRING_DIRECT, "only the direct STRING reader is active");
	CK(scanner.obj.values.n == 10 && !scanner.obj.values.failed, "nine words and one binary marker");
	CK(scanner.ledger.resident > 0, "the marker array is charged");
	CK(!sx_value_hit(&scanner, rules[0].form, 0), "object starts without hits");
}

static void finish_values(unsigned members, int cross)
{
	unsigned count = (members & 1u) + ((members >> 1) & 1u) + ((members >> 2) & 1u);
	const int expected[] = {count == 3, count != 0, count >= 2, cross};

	for (unsigned i = 0; i < 3; i++)
		for (unsigned id = 0; id < 3; id++)
			CK(sx_value_hit(&scanner, rules[i].form, id) == (int)((members >> id) & 1u),
			   "mask %u owner %u marker %u", members, i, id);
	CK(sx_value_hit(&scanner, rules[3].form, 0) == cross, "same ID under another owner");
	CK(!sx_value_hit(&scanner, rules[3].form, 1), "undeclared ID has no answer");
	CK(!oc_diag_form_ask(&scanner, &ctx, 1) && !done, "an early ask must not cache absence");
	scanner.obj.values.ready = 1;
	for (unsigned i = 0; i < 4; i++) {
		CK(oc_diag_form_ask(&scanner, &ctx, i) == expected[i], "mask %u rule %u", members, i);
		CK(oc_diag_form_hit(&scanner, i) == expected[i], "stored answer for rule %u", i);
	}
	CK(done == 15 && hit == expr, "all four expressions evaluated");
	uint64_t asks = scanner.st.work_form_asks;
	CK(oc_diag_form_ask(&scanner, &ctx, 2) == expected[2] && scanner.st.work_form_asks == asks,
	   "second threshold lookup uses cached answer");
	sx_values_drop(&scanner);
	CK(!scanner.ledger.resident && !sx_string_readers(&scanner), "drop releases storage and reader state");
	CK(!sx_value_hit(&scanner, rules[3].form, 0), "drop releases hits");
}

static void declarations(void)
{
	static const uint8_t words[][8] = {"ALPHA", "(beta)", "xgamma"};
	static const uint8_t list[] = "alpha\0beta";
	static const uint8_t holes[] = "\0\0alpha\0\0beta\0\0";
	static const uint8_t fragments[] = "al\0pha\0betax\0alpha!";
	uint8_t tmp[8];

	for (unsigned mask = 0; mask < 8; mask++) {
		begin_values();
		sx_string_declare(&scanner, &ctx, NULL, 0);
		sx_string_array(&scanner, &ctx, list, 0);
		CK(!(scanner.cur.present & KOF_SCAN_STRING), "empty declarations do not mark STRING present");
		for (unsigned i = 0; i < 3; i++) {
			if (!(mask & (1u << i)))
				continue;
			size_t n = strlen((const char *)words[i]);
			memcpy(tmp, words[i], n);
			sx_string_declare(&scanner, &ctx, tmp, n);
			sx_string_declare(&scanner, &ctx, tmp, n);
			memset(tmp, '?', sizeof tmp);
		}
		CK(!!(scanner.cur.present & KOF_SCAN_STRING) == !!mask, "STRING presence for mask %u", mask);
		finish_values(mask, 0);
	}

	/* Identical bytes, different declarations. Only the single buffer can
	 * contain a marker spanning NUL. NUL itself is not TOKEN whitespace. */
	begin_values();
	sx_string_array(&scanner, &ctx, list, sizeof list - 1);
	finish_values(3, 0);
	begin_values();
	sx_string_declare(&scanner, &ctx, list, sizeof list - 1);
	finish_values(2, 1);
	begin_values();
	sx_string_array(&scanner, &ctx, holes, sizeof holes - 1);
	finish_values(3, 0);
	begin_values();
	sx_string_array(&scanner, &ctx, fragments, sizeof fragments - 1);
	finish_values(0, 0);
}

/* Readers are selected before collection. A partial list must never
 * produce a final answer, even if the surviving markers already match. */
static void selection_and_limits(void)
{
	static const uint8_t text[] = "alpha beta gamma";
	const uint64_t room = scanner.ledger.resident_max;
	const uint64_t limits = scanner.st.limit_hits;

	engine.scan_mask = 0;
	sx_values_begin(&scanner, &ctx);
	CK(!sx_string_readers(&scanner) && !scanner.ledger.resident, "no STRING demand costs no marker storage");
	sx_values_drop(&scanner);
	engine.scan_mask = KOF_SCAN_STRING;

	scanner.obj.diag.all = 0;
	rules[0].users_known = 1;
	rules[1].n_when = 1;
	rules[1].when[0] = (struct kof_diag_when){KOF_FACT_FORMAT, KOF_FMT_ELF};
	sx_values_begin(&scanner, &ctx);
	sx_string_declare(&scanner, &ctx, text, sizeof text - 1);
	CK(!sx_value_hit(&scanner, rules[0].form, 0), "unused rule was not collected");
	CK(!sx_value_hit(&scanner, rules[1].form, 0), "wrong-format rule was not collected");
	CK(sx_value_hit(&scanner, rules[2].form, 0), "active rule sees the same marker");
	/* Use this allocation as the next object's budget, without assuming a
	 * byte size for the scanner's private marker descriptor. */
	scanner.ledger.resident_max = scanner.ledger.resident;
	sx_values_drop(&scanner);
	scanner.obj.diag.all = 1;
	rules[0].users_known = 0;
	rules[1].n_when = 0;

	sx_values_begin(&scanner, &ctx);
	CK(scanner.obj.values.failed && scanner.obj.open.cut, "insufficient marker budget reports a cut");
	CK(scanner.st.limit_hits == limits + 1, "one budget event for the entire object");
	CK(scanner.ledger.resident <= scanner.ledger.resident_max, "marker allocation respects budget");
	sx_string_declare(&scanner, &ctx, text, sizeof text - 1);
	CK(sx_value_hit(&scanner, rules[0].form, 0), "the partial list has a real hit");
	scanner.obj.values.ready = 1;
	CK(!oc_diag_form_ask(&scanner, &ctx, 0) && !done, "partial evidence cannot settle a form");
	sx_values_drop(&scanner);
	CK(!scanner.ledger.resident && !scanner.obj.values.failed, "dropping a partial list returns its charge");
	scanner.obj.open.cut = 0;
	scanner.ledger.resident_max = room;
}

int main(void)
{
	static const uint8_t modes[] = {KOF_FORM_R_ALL, KOF_FORM_R_ANY, KOF_FORM_R_MULTI, KOF_FORM_R_ANY};
	struct kof_form *forms[4] = {0};

	engine.diag = rules;
	engine.n_diag = 4;
	engine.scan_mask = KOF_SCAN_STRING;
	scanner.eng = &engine;
	scanner.obj.diag.all = 1;
	scanner.diag.cap = 4;
	scanner.diag.fdone = &done;
	scanner.diag.fhit = &hit;
	scanner.diag.fexpr = &expr;
	scanner.ledger.resident_max = 1u << 20;
	ctx.format = KOF_FMT_SCRIPT;
	for (unsigned i = 0; i < 4; i++) {
		forms[i] = make_form(modes[i], i == 3);
		CK(forms[i], "build form %u", i);
		rules[i].form = forms[i];
		rules[i].name = "string-test";
	}
	if (!he_fails) {
		selection_and_limits();
		declarations();
	}
	for (unsigned i = 0; i < 4; i++)
		kof_form_free(forms[i]);
	printf("api_engine_values: %u checks, %u failed\n", he_checks, he_fails);
	return he_fails != 0;
}
