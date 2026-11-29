/*
 * kx_keys - the viewer's ONE text field (kofexamine/kv_keys.c, field_key) as the number boxes and the Go to box use it (metaid, owner
 * 2026-11-29: "cái sửa của thằng số kia khong có hỗ trợ ctrl a với mấy cái như sửa entry của text à? phải có hỗ trợ chứ").
 *
 *   paste      a paste takes only what the field takes typed (field_key's `accept`)
 *   numbers    an option's value and a metadata leaf's number: Ctrl+A selects, typing replaces the selection, the arrows move the caret,
 *              a paste is filtered, Enter commits (the leaf's through the engine's reader, kof_meta_num_read)
 *   go to      the same keys in the Go to box, which takes only an offset's characters
 *
 * RED on the tree before metaid: field_key's paste ignored `accept` ("1a2" pasted into a digits field), and the number and Go to boxes
 * were editors of their own that knew no Ctrl+A, no arrows and no paste (a Ctrl+A then "5" on "100" gave 1005). Why the old tests missed
 * it: (a) no test drove these keys - kx_dash stubs field_key, and the TUI goldens type into no number box.
 *
 * kv_input.c (the paste's source, a static) and kv_keys.c are #included; kv_field.c gives the selection. Nothing else of the viewer is
 * linked: what the tested keys do not reach is left unresolved (UT_LDX), the two accept filters the keys name are the viewer's one-liners.
 */
#define _GNU_SOURCE
#include "../../kofexamine/kv_input.c"
#include "../../kofexamine/kv_keys.c"
#include "../../kofexamine/kv_field.c"
#include "../../libkofeng/detectors/linkage/kofmeta.h"

/* What kv_input.c names that the keys do not reach (as tests/unit/kx_input.c stubs them). */
int byte_text(uint8_t c) { (void)c; return 0; }
struct object *cur_obj(struct view *v) { (void)v; return NULL; }
int decl_top(void) { return 0; }
int64_t dis_max_bias(struct view *v) { (void)v; return 0; }
int dis_top(void) { return 0; }
int hex_bot(void) { return 0; }
int hex_last(void) { return 0; }
uint64_t hex_max(const struct view *v) { (void)v; return 0; }
int hex_top(void) { return 0; }
size_t paste_extern(char *out, size_t cap) { (void)out; (void)cap; return 0; }
int text_pane(struct view *v) { (void)v; return 0; }
int txt_bot(const struct view *v) { (void)v; return 0; }
void txt_hscroll(struct view *v, int by) { (void)v; (void)by; }
const uint8_t *view_bytes(const struct view *v, uint64_t *n) { (void)v; if (n) *n = 0; return NULL; }
uint64_t view_map(const struct view *v, uint64_t at, uint64_t *run) { (void)v; (void)at; (void)run; return 0; }
char   g_clip[8192];
size_t g_clip_n;
int    g_cols, g_decl_rows, g_disasm_rows, g_mod_ctrl, g_mod_shift, g_mx, g_my, g_wheel;

/* The viewer's accept filters (kv_mutation.c, kv_decl_blocks.c), which this test does not link. */
int mtn_digit(int c) { return c >= '0' && c <= '9'; }
int at_digit(int c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == 'x' || c == 'X'; }

static struct view V;
static int fails, checks;

#define CK(cond, what) do { checks++; if (!(cond)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, what); fails++; } } while (0)

static void paste(const char *s)
{
	g_paste_n = strlen(s);
	memcpy(g_paste, s, g_paste_n);
}

static void keys(const char *s)
{
	for (; *s; s++)
		(void)handle_chooser_key(&V, (unsigned char)*s);
}

static int digit(int c)
{
	return c >= '0' && c <= '9';
}

static uint16_t attr_of(unsigned group, const char *name)
{
	unsigned n = 0, i;
	const struct kof_meta_attr *a = kof_meta_attrs(group, &n);

	for (i = 0; a && i < n; i++)
		if (!strcmp(a[i].name, name))
			return a[i].id;
	return 0;
}

int main(void)
{
	char buf[32];

	/* field_key's paste takes what the field takes typed. RED: "1a2" */
	memset(&V, 0, sizeof V);
	buf[0] = 0;
	V.edit = V.edit_prev = 5;
	paste("1a2 3");
	(void)field_key(&V, buf, sizeof buf, K_PASTE, digit);
	CK(!strcmp(buf, "123"), buf);
	paste("x\ty");
	(void)field_key(&V, buf, sizeof buf, K_PASTE, NULL);
	CK(!strcmp(buf, "123xy"), buf);

	/* an option's value: Ctrl+A, typing over the selection, Enter commits. RED: "1005" */
	memset(&V, 0, sizeof V);
	snprintf(V.num, sizeof V.num, "100");
	V.edit = V.edit_prev = 200 + OPT_SIZE;
	V.caret = 3;
	keys("\x01" "5\r");
	CK(V.edit == 0 && V.ed.dr.opt_val[OPT_SIZE] == 5u, V.num);
	/* opened selected (field_open_selected): the first key replaces; the arrows move the caret; a letter is not a digit */
	snprintf(V.num, sizeof V.num, "100");
	field_open_selected(&V, 200 + OPT_SIZE, V.num);
	keys("42");
	(void)handle_chooser_key(&V, K_LEFT);
	keys("x9\r");
	CK(V.ed.dr.opt_val[OPT_SIZE] == 492u, V.num);
	/* a paste into it keeps the digits */
	field_open_selected(&V, 200 + OPT_SIZE, V.num);
	paste("7a7");
	(void)handle_chooser_key(&V, K_PASTE);
	keys("\r");
	CK(V.ed.dr.opt_val[OPT_SIZE] == 77u, V.num);

	/* a metadata leaf's number, read by the engine: a whole one takes 0x, a real one '.', Esc commits too */
	memset(&V, 0, sizeof V);
	V.ed.dr.n_mb = 2;
	V.ed.dr.mb[0].group = KOF_MG_ELF_SECTION;
	V.ed.dr.mb[0].cl.attr = attr_of(KOF_MG_ELF_SECTION, "size");
	V.ed.dr.mb[1].group = KOF_MG_ELF_SECTION;
	V.ed.dr.mb[1].cl.attr = attr_of(KOF_MG_ELF_SECTION, "entropy");
	CK(V.ed.dr.mb[0].cl.attr && V.ed.dr.mb[1].cl.attr, "the attributes");
	snprintf(V.num, sizeof V.num, "100");
	field_open_selected(&V, ED_MBVAL, V.num);
	keys("0x1g0\x1b");
	CK(V.edit == 0 && V.ed.dr.mb[0].cl.num == 16u, V.num);
	snprintf(V.num, sizeof V.num, "7.25");
	field_open_selected(&V, ED_MBVAL + 1, V.num);
	(void)handle_chooser_key(&V, K_END);
	keys("5\r");
	{
		uint64_t want = 0;

		CK(kof_meta_num_read(V.ed.dr.mb[1].cl.attr, "7.255", 5, &want) && V.ed.dr.mb[1].cl.num == want, V.num);
	}

	/* the Go to box: the same keys, an offset's characters only. RED: "0x102" (no Ctrl+A), "0x1g0" */
	memset(&V, 0, sizeof V);
	V.goto_open = 1;
	V.edit = 520;
	keys("0x1g0");
	CK(!strcmp(V.gotobuf, "0x10"), V.gotobuf);
	keys("\x01" "2");
	CK(!strcmp(V.gotobuf, "2"), V.gotobuf);
	paste("0n1z5");
	(void)handle_chooser_key(&V, K_PASTE);
	CK(!strcmp(V.gotobuf, "20n15"), V.gotobuf);
	(void)handle_chooser_key(&V, 27);
	CK(!V.goto_open && V.edit == 0, "Esc closes the box");

	printf("kx_keys: %d check(s), %d failure(s)\n", checks, fails);
	return fails != 0;
}
