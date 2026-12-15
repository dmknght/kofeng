/*
 * kv_shared.h - what the units share: the prototypes of every function more than one unit
 * calls, and the globals more than one unit touches.
 *
 * The prototypes of the draft panel and its pick-lists are in kv_proto_decl.h.
 * A part of kv.h, included by it and by nothing else.
 */
#ifndef KV_SHARED_H
#define KV_SHARED_H

/* ===== what the units share: functions ===== */
const char *byte_colour(uint8_t c);
void dis_paint(struct out *o, const char *text);
int hex_top(void);
int hex_bot(void);
int mark_row(void);
int dis_top(void);
int evt_top(void);
int hex_last(void);
int byte_text(uint8_t c);
int literal_safe(const uint8_t *b, uint32_t n);
uint32_t obj_region_bits(const struct object *o, uint32_t *out,
				uint32_t cap);
struct object *cur_obj(struct view *v);
const struct kgenome_func_set *mtn_funcs(struct view *v, struct object *o);
const struct kof_diag_report *decided_diags(struct view *v, const struct object *ob, uint32_t *n);
const char *file_verdict_of(const struct view *v, const struct object *ob);
int on_object(const char *name, const void *bytes, uint64_t len,
		     const struct kof_result *res, void *user);
void proc_collect(struct view *v, kof_engine *eng, uint32_t pid);
void objects_collect(struct view *v, kof_engine *eng);
/* Registers the collector of the engine's walk on a scan that reports objects (kv_collect.c). */
void scan_collect(struct view *v, struct kof_scan_option *opt);
const char *sym_byte_colour(const uint8_t *b, uint32_t n, uint64_t off);
int sym_view(const struct view *v);
const uint8_t *sym_block(const struct view *v, uint64_t *n);
uint32_t sym_half(const struct object *o, uint32_t mask,
			 struct kof_range *ext, uint32_t cap, uint64_t *bytes);
uint32_t sym_row_mask(uint8_t which);
uint8_t sym_which_of(uint32_t mask);
uint32_t sym_half_recs(const struct object *o, uint32_t mask,
			      struct kof_range *ext, uint32_t cap,
			      uint32_t *idx, uint32_t idx_cap);
void objects_examine_from(struct view *v, kof_engine *eng, uint32_t from);
void objects_examine(struct view *v, kof_engine *eng);
int decl_top(void);
const struct kof_parser *obj_region_vocab(const struct object *o);
void obj_label(const struct object *o, char *out, size_t cap);
void log_scan_verbs(struct view *v);
void log_window(struct view *v);
int log_window_from(struct view *v, uint64_t first);
void tree_build(struct view *v);
uint64_t hex_max(const struct view *v);
int evt_have_rec(const struct view *v);
int evt_live(const struct view *v);
const char *evt_byte_colour(const struct view *v, uint64_t off);
int evt_zones(const struct view *v, int *meta, int *n_meta,
		     int *warn, int *n_warn);
int evt_warn_lines(const struct view *v);
int evt_meta_lines(const struct view *v);
int evt_box_top(const struct view *v);
const char *evt_box_text(const struct view *v, char *buf, size_t cap,
				size_t *len);
int evt_box_total(const struct view *v);
int evt_text_at(const struct view *v, int my, int mx, int *ch);
int evt_meta_at(const struct view *v, int my, int mx);
void evt_reveal_char(struct view *v, int c);
void evt_sync_hex(struct view *v, int reveal);
size_t evt_sel_text(const struct view *v, char *out, size_t cap);
void evt_load(struct view *v);
void view_select(struct view *v);
void goto_node(struct view *v, uint32_t k);
const uint8_t *view_bytes(const struct view *v, uint64_t *n);
uint64_t view_map(const struct view *v, uint64_t at, uint64_t *run);
/* view_map over any list of extents (a region of the selected view, or the one extent of a function): the file offset of byte `at`, and how much of that run is left. */
uint64_t ext_map(const struct kof_range *ext, uint32_t n_ext, uint64_t at, uint64_t *run);
uint64_t view_unmap(const struct view *v, uint64_t off);
int mtn_kept_any(const struct view *v);
uint32_t mtn_at_byte(const struct view *v);
const char *mtn_lit_at(const struct view *v, uint64_t rgn_off);
void mtn_segment(struct view *v);
void mtn_rescore(struct view *v);
void row_start(struct out *o, int row, int col);
void draw_frame(struct out *o, struct view *v);
void draw_tree(struct out *o, struct view *v);
int in_sel(const struct view *v, uint64_t at);
int decl_kind(struct view *v, uint64_t off);
void sym_flag_str(uint8_t f, char *out);
void sym_shn_str(const uint8_t *r, char *out, size_t n);
uint64_t txt_line_start(struct view *v, const uint8_t *base,
			       uint64_t base_n, uint64_t at, int rendered);
uint64_t txt_line_end(struct view *v, const uint8_t *base,
			     uint64_t base_n, uint64_t at, int rendered);
uint64_t txt_line_of(struct view *v, const uint8_t *base,
			    uint64_t base_n, uint64_t at, int rendered);
uint64_t txt_max_top(struct view *v, const uint8_t *base,
			    uint64_t base_n, int rows, int rendered);
int txt_pretty_view(struct object *ob, const uint8_t **p, uint64_t *n);
int txt_bot(const struct view *v);
void draw_text(struct out *o, struct view *v);
int text_under(struct view *v, int row, int col, uint64_t *out,
		      uint64_t *out_line, uint32_t *out_col);
void draft_seed_target(struct view *v);
void txt_hscroll(struct view *v, int by);
uint64_t txt_home_end(struct view *v);
int view_can_text(struct view *v);
void view_toggle_text(struct view *v);
int text_pane(struct view *v);
void draw_hex(struct out *o, struct view *v);
int cmatch_ok(struct view *v, uint32_t c, uint32_t m);
void prow_build(struct view *v);
uint32_t decl_cap_rows(const struct view *v);
int blk_win_rows(const struct view *v, int *top, int *bot, int *full);
void sec_bar(struct out *o, struct view *v, int row, const char *text);
int fsel_range(const struct view *v, uint32_t *lo, uint32_t *hi);
void fsel_clear(struct view *v);
void fsel_set(struct view *v, uint32_t a, uint32_t b);
int field_room(const char *text, const char *ph, int editing, int max);
void field_draw(struct out *o, const char *text, uint32_t caret,
		       uint32_t *off, int room, int editing, const char *ph);
uint64_t dis_hex_shown(const struct view *v);
uint64_t dis_span_of(const struct view *v);
int64_t dis_max_bias(struct view *v);
void dis_follow_hex(struct view *v);
void dis_bias_to_sel(struct view *v);
void dis_span(const struct view *v, uint64_t *at0, int *c0,
		     uint64_t *at1, int *c1);
int dis_hex_sel(const struct view *v);
int dis_cols(const struct view *v, uint64_t at, uint64_t alen, int len,
		    int *from, int *to);
void dis_sync_bytes(struct view *v);
int dis_real_row(const struct view *v, int idx);
unsigned dis_format(struct view *v, uint64_t *at, char *line, size_t cap,
			   uint8_t *bytes_out, unsigned *ix_len_out,
			   int *ok_out, char *text_out, size_t text_cap);
uint64_t dis_sync(struct view *v, uint64_t want);
/* The disassembly of one function of the current object as rows (kv_disasm.c): each row a string with its colours, the same formatter and palette as the panel. */
struct dis_func_rows {
	char **row;
	uint32_t n, width;      /* rows, and the widest in printable columns */
	uint64_t unlisted;      /* bytes of the function not listed (the bound): the last row says it */
};
void dis_func_rows(struct view *v, uint64_t off, uint64_t len, uint64_t max_insn, struct dis_func_rows *r);
void dis_func_rows_free(struct dis_func_rows *r);
void draw_evt(struct out *o, struct view *v);
void draw_disasm(struct out *o, struct view *v);
void dis_toggle(struct view *v, uint64_t at, uint64_t len);
void dis_analyse(struct view *v);
void dis_drop_analysis(struct view *v);
void draw_marker_line(struct out *o, struct view *v);
int menu_enabled(struct view *v, int a);
int menu_hit(struct view *v);
void menu_open_at(struct view *v, int row, int col);
void menu_step(struct view *v, int d);
void draw_menu(struct out *o, struct view *v);
void copy_osc52(const char *bytes, size_t n);
void dis_copy(struct view *v);
void copy_said(struct view *v, size_t n);
void copy_offset(struct view *v, int hex);
void copy_selection(struct view *v, int as_hex);
void menu_run(struct view *v, int a);
void redraw(struct view *v);
int byte_under(struct view *v, int row, int col, uint64_t *out);
uint32_t node_at(struct view *v, uint32_t obj, uint64_t file_off);
void view_show_in(struct view *v, uint32_t obj, uint8_t sym,
			 uint64_t off, int narrow);
void view_show_decl(struct view *v, const struct decl *d, uint64_t off);
int rx_compile(const char *text, uint8_t *prog, uint32_t cap,
		      uint32_t *n_out, char *err, size_t err_n);
void find_compile(struct view *v);
void find_run(struct view *v, int back);
int bar_has_sub(int i);
int obj_maybe_code(const struct object *o);
int dump_needs_rebuild(const struct view *v, int use_emu);
int bar_enabled(struct view *v, int i);
int bar_col(int m);
void draw_bar(struct out *o, struct view *v);
int bar_item_at(struct view *v, int row, int col);
/*
 * THE OVERLAYS ABOVE THE PANES, BOTTOM TO TOP: the ONE z-order. redraw_pass (kv_screen.c, kv_layer_draw) paints them in this order and click()
 * (kv_click.c, layer_click) asks them in the reverse order, so what is drawn on top is what takes a press. It was two orders: the menu bar and
 * its drop-down were painted under every dialog but asked before them, so a dialog drawn over an open drop-down hid items that a press there
 * still ran (owner, 2026-11-23). The bar is last: a drop-down is opened last (a press anywhere else closes it), and no dialog paints its row.
 */
enum kv_layer {
	KV_LAYER_PROP = 0,      /* the dashboard (Overview and its pages), modal */
	KV_LAYER_FAM,           /* Pathogens */
	KV_LAYER_TAGS,          /* Syndromes */
	KV_LAYER_CFGD,          /* a function's CFG */
	KV_LAYER_OBFD,          /* an obfuscation algorithm's dialog */
	KV_LAYER_HELP,          /* the help boxes */
	KV_LAYER_CHOOSER,       /* a pick-list */
	KV_LAYER_BAR,           /* the menu bar and its open drop-down */
	KV_LAYER_COUNT
};
/* Paint one overlay when it is up. -1: it says nothing about the panes under it; 0/1: whether a box of it moved off panes that must be repainted. */
int kv_layer_draw(struct out *o, struct view *v, enum kv_layer l);
int vis_cols(const char *s);
void draw_help(struct out *o, struct view *v);
void prop_off(char *out, size_t cap, uint64_t v);
void prop_perm(char *out, size_t cap, unsigned p);
/* kv_props_table.c: a point on the page, answered from the tables' returned geometry (kv_table.h) */
int prop_cell_at(const struct view *v, int y, int x, uint32_t *slot, uint32_t *row, int *k);
const char *prop_cell_text(const struct view *v, uint32_t slot, uint32_t row, int k);
size_t prop_row_text(const struct view *v, uint32_t slot, uint32_t row, char *out, size_t cap);
void prop_tabs_free(struct view *v);
uint32_t obj_ancestors(const struct view *v, const struct object *ob,
			      const struct object **out, uint32_t cap);
void prop_build(struct view *v);
/* The engine's explanation of the object (kscan_explain, run once for its root): NULL when there is nothing to ask - no engine, no
 * bytes, a log or a process - or the object is not in the run. It also fills ob->diag from the run, once. */
const struct kdet_object *view_explain(struct view *v, const struct object *ob);
void page_draw(struct out *o, struct view *v, struct page *p);
void draw_prop(struct out *o, struct view *v);
const char *base_name(const char *path);
void editor_attach(struct view *v);
void emu_here(struct view *v);
void kv_emu_keep(struct object *o, const struct kof_result *res);
void kv_emu_rows(const struct object *o);
void separate_now(struct view *v);
int tree_has_emu(const struct view *v);
void dump_all(struct view *v, int use_emu);
int dir_pick(const char *folder, const char *from, int which,
		    char *out, size_t cap);
void open_step(struct view *v, int dir);
void rebuild_db(struct view *v);
void bar_enter_sub(struct view *v, int i);
void bar_open_menu(struct view *v, int menu);
void bar_move_item(struct view *v, int dir);
void bar_run(struct view *v, int i);
enum kv_nav kv_nav_key(int key);
size_t paste_src(int k, const char **out);
int key_pending(void);
int read_key(void);
void hex_step(struct view *v, long lines);
void hit_wheel_text(struct view *v, uint32_t arg);
void hit_hwheel_text(struct view *v, uint32_t arg);
uint64_t now_ms(void);
void select_run(struct view *v);
void cnd_id_click(struct view *v, uint32_t g);
void bar_to(struct view *v, int which);
int bar_under(struct view *v);
void dlg_rec_begin(struct view *v, int y0, int x0);
void dlg_rec_src(struct view *v, uint32_t idx);
int dlg_row_of_src(const struct view *v, int src);
int dlg_col_of_byte(const struct view *v, int row, uint32_t byte);
void dlg_rec_text(struct view *v, const char *plain);
int dlg_span(const struct view *v, int *r0, int *c0, int *r1, int *c1);
void dlg_paint_sel(struct out *o, struct view *v);
int dlg_at(const struct view *v, int row, int col, int *r, int *c);
void dlg_copy(struct view *v);
int dlg_click_count(struct view *v, int r, int c);
void dlg_select_full(struct view *v, int r, int c0, int c1, const char *text, size_t n);
/* kv_props_tab.c: the dashboard's pages and the controls of its tab strip */
void prop_show(struct view *v);
void prop_show_infection(struct view *v);
void prop_close(struct view *v);
void prop_page_set(struct view *v, unsigned pg);
int prop_click(struct view *v);
int prop_page_key(struct view *v, int k);
void prop_scroll(struct view *v, int dy, int dx);
void prop_bar_to(struct view *v);

void prop_filter_over(struct out *o, struct view *v, int y0, int x0, int y1, int x1);
void prop_sym_filter_compile(struct view *v);
void enc_do(struct view *v);
void draw_enc(struct out *o, struct view *v);
void enc_open_with(struct view *v, const uint8_t *p, uint32_t n);
size_t enc_sel_text(struct view *v, char *out, size_t cap);
int enc_click(struct view *v, int rclick);
void goto_take(struct view *v);
void draw_goto(struct out *o, struct view *v);
int goto_click(struct view *v);
/* kv_dialogs.c: the Open dialog (File > Open, Ctrl+O). opendlg_show is the one
 * function both entry points call. */
void opendlg_show(struct view *v);
void opendlg_take(struct view *v);
void draw_opendlg(struct out *o, struct view *v);
int opendlg_click(struct view *v);
void draw_find(struct out *o, struct view *v);
int dframe_grab(struct view *v, struct dframe *f);
void dlg_hold(struct view *v, struct dlg_off *off);
/* The framed dialogs' parts (kv_dialogs.c), shared by the dialogs that are not in that file (kv_families.c). */
int dframe_begin(struct out *o, struct dframe *f, const char *title, int want_w, int want_h, int close);
void dframe_done(struct out *o, struct dframe *f);
void dframe_row(struct out *o, const struct dframe *f, int r);
void dframe_edge(struct out *o, const struct dframe *f);
void dframe_end(struct out *o, const struct dframe *f, const char *foot);
int dframe_hit_close(const struct dframe *f, int my, int mx);
/* kv_page.c: one page line with its colour escapes onto the screen, padded to `room` columns. */
void prop_put(struct out *o, const char *s, int room, int sa, int sb);
/* kv_families.c: Manage > Pathogens. */
void fam_open(struct view *v);
/* The catalog made and loaded on first use (the dialog's own load); *created says this call made it. NULL when memory is out. */
struct kv_fam_ui *fam_ensure(struct view *v, int *created);
void fam_free(struct view *v);
int fam_up(const struct view *v);
void draw_fam(struct out *o, struct view *v);
/* After draw_fam: did a box of the dialog move, shrink, open or close since the last frame drawn? (then the panes under it must be painted again) */
int fam_uncovered(struct view *v);
int fam_click(struct view *v, int rclick);
int handle_fam_key(struct view *v, int k);
/* kv_tags.c: Manage > Syndromes (the same contract as the Pathogens functions above). */
void tags_open(struct view *v);
struct kv_tag_ui *tags_ensure(struct view *v);
void tags_free(struct view *v);
int tags_up(const struct view *v);
void draw_tags(struct out *o, struct view *v);
int tags_uncovered(struct view *v);
int tags_click(struct view *v, int rclick);
int handle_tags_key(struct view *v, int k);
/* kv_cfgdlg.c: the CFG dialog of one function (the engine's graph, drawn by kv_graph.c, in the dialog frame): made by cfgd_open from the request hit_plg_cfg fills. */
struct kof_cfgview_req;
void cfgd_open(struct view *v, const struct kof_cfgview_req *rq, const struct object *o);
void cfgd_free(struct view *v);
int cfgd_up(const struct view *v);
void draw_cfgd(struct out *o, struct view *v);
int cfgd_uncovered(struct view *v);
int cfgd_click(struct view *v, int rclick);
int handle_cfgd_key(struct view *v, int k);
/* kv_obfdlg.c: the small dialog of an obfuscation algorithm (MaLeWo, Jen-Shannon: kv_dashdata.c's rows), opened by a press on its name. */
void obfd_open(struct view *v, uint32_t alg);
int obfd_press(struct view *v, int y, int x, int rw, int c);
void obfd_free(struct view *v);
int obfd_up(const struct view *v);
void draw_obfd(struct out *o, struct view *v);
int obfd_uncovered(struct view *v);
int obfd_click(struct view *v, int rclick);
int handle_obfd_key(struct view *v, int k);
int find_click(struct view *v);
int click_menu(struct view *v);
void hit_reset(struct view *v);
void hit_zone(struct view *v, int y0, int x0, int y1, int x1,
		     uint8_t btn, void (*fn)(struct view *, uint32_t),
		     uint32_t arg);
void hit_add(struct view *v, int y, int x0, int x1,
		    void (*fn)(struct view *, uint32_t), uint32_t arg);
int hit_run(struct view *v, uint8_t want);
void hit_row_none(struct view *v, uint32_t arg);
void hit_row_addcond(struct view *v, uint32_t arg);
void hit_row_cond(struct view *v, uint32_t g);
void click(struct view *v, int rclick);
int handle_f10(struct view *v, int k);
int handle_bar_key(struct view *v, int k);
int handle_copy_key(struct view *v, int k);
int handle_enc_key(struct view *v, int k);
int handle_prop_key(struct view *v, int k);
int handle_chooser_key(struct view *v, int k);
void on_drag(struct view *v);
void on_release(struct view *v);
int handle(struct view *v, int k);
int file_open(struct view *v, const char *path, kof_engine *eng);
/*
 * kv_main.c: let go of whatever file or process is open, keeping the
 * session - the reset file_open and proc_open both do before loading what
 * they were asked to show. The caller's v->eng does not survive it (see the
 * function's own comment); every caller restores it right after. File >
 * Close (BI_CLOSE, kv_bar.c) calls it with nothing loaded afterwards.
 */
void view_close(struct view *v);
size_t paste_extern(char *out, size_t cap);

/* ===== what the units share: state ===== */
extern const char *const mtn_colour[MTN_COLOURS];
extern int g_decl_rows;
extern int g_disasm_rows;
extern int g_evt_rows;
extern const char *const opt_word[OPT_COUNT];
const char *gate_word(uint16_t fact);
extern int g_mx, g_my;
extern int g_wheel;
struct kv_g_fld {
	int      row, col, room;
	uint32_t off, len;
};
extern struct kv_g_fld g_fld;
struct kv_g_fsel { uint32_t lo, hi; };
extern struct kv_g_fsel g_fsel;
extern char   g_clip[8192];
extern size_t g_clip_n;
extern const char *const bar_name[BM_COUNT];
extern struct prop_line g_prop[PROP_MAX];
extern uint32_t         g_n_prop;
extern int g_mod_shift;
extern int g_mod_ctrl;
extern struct dframe g_goto_f, g_find_f, g_enc_f, g_opendlg_f;


#endif /* KV_SHARED_H */
