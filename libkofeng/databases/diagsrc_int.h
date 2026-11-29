/*
 * diagsrc_int.h - what the units of the diagnose-source reader share (diagsrc.c,
 * diagsrc_parse.c, diagsrc_resolve.c). Private to databases/.
 */

#ifndef KOFENG_DIAGSRC_INT_H
#define KOFENG_DIAGSRC_INT_H

#include "../analyzers/diseases/kofdisease.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <kofmod/kofsig.h>
#include <kofmod/kofdiagtree.h>
#include "../kofcore/kofcore.h"
#include <kofmod/elf.h>
#include <kofmod/pe.h>
#include <kofmod/script.h>
#include <celllysis/nucleo.h>
#include "diagsrc.h"

int kof_dsrc_when_value(const char *w, uint64_t *out);
int kof_dsrc_kind_of(const char *w, uint8_t *out);
int kof_dsrc_flag_of(const char *w, uint16_t *out);
void kof_dsrc_say_warn(const struct kof_dsrc_report *r, const char *msg);
char *kof_dsrc_blanked(const char *t, size_t n);

/* One more item of `d`, zeroed and not yet counted (the caller fills it and does d->n++), or NULL with the error said
 * when the list is full. Shared by the graph's line handlers and the form's. */
struct kof_dsrc_item *kof_dsrc_add_item(struct kof_dsrc *d, int *errs, const struct kof_dsrc_report *r,
					unsigned line, unsigned kind);

/*
 * THE ARGUMENTS OF A GATE CONDITION, read and written by ONE pair of functions for the two places a source may state one:
 * the gate (KOF_DIAG_HAS_ATTRB / KOF_DIAG_HAS_ANOMALY, diagsrc_parse.c and diagsrc.c) and a form's leaf (KOF_DIAG_FACT /
 * KOF_DIAG_ANOMALY, diagsrc_form.c). kof_dsrc_fact_read reads "fact [| op]" and "value" into the fact in its one form
 * (kof_diag_fact_canon) and the value; kof_dsrc_anomaly_read reads "KOF_FMT_x" and the anomaly's name into the format and
 * the bit. Each answers 1, or 0 with `why` holding the sentence the caller says. kof_dsrc_fact_words / kof_dsrc_anomaly_words write
 * the two arguments back ("KOF_FACT_SECTIONS | KOF_FACT_OP_GT, 3"): the length, or 0 when the item cannot be written.
 */
int kof_dsrc_fact_read(const char *fw, const char *vw, uint16_t *fact, uint64_t *val, char *why, size_t cap);
int kof_dsrc_anomaly_read(const char *fw, const char *nw, uint16_t *fmt, uint16_t *bit, char *why, size_t cap);
size_t kof_dsrc_fact_words(uint16_t fact, uint64_t val, char *out, size_t cap);
size_t kof_dsrc_anomaly_words(uint16_t fmt, uint16_t bit, char *out, size_t cap);

/* The detection form (diagsrc_form.c). kof_dsrc_form_line reads one line if it is a form declaration (1: it was, and
 * any error is said), kof_dsrc_form_print writes one item (0: it cannot be written), kof_dsrc_form_item_same compares
 * the texts of two items, kof_dsrc_form_resolve turns the items into a form (NULL with *has 0 when the source has none,
 * NULL with *nerr raised when it does not resolve). */
int kof_dsrc_form_line(struct kof_dsrc *d, const struct kof_dsrc_report *r, int *errs, unsigned lineno, const char *line);
size_t kof_dsrc_form_print(const struct kof_dsrc_item *it, char *out, size_t cap);
/* One piece of a declaration appended to `out` at *o (printf): 0 when it does not fit. The form's printers' one writer. */
int kof_dsrc_put(char *out, size_t cap, size_t *o, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
/*
 * KOF_META (diagsrc_form_meta.c): kof_dsrc_meta_read reads the declaration's arguments after its name (p[i], n[i] bytes each: the group,
 * the attribute, the operator, the values) into the query's bytes (kof_form_query_write; *bytes is the caller's to free), NULL or the
 * reason; kof_dsrc_meta_print writes the declaration named `name` back from those bytes, its length or 0.
 */
const char *kof_dsrc_meta_read(const char *const *p, const size_t *n, int na, uint8_t **bytes, size_t *bn);
size_t kof_dsrc_meta_print(const char *name, const uint8_t *bytes, size_t bn, char *out, size_t cap);
int kof_dsrc_form_item_same(const struct kof_dsrc_item *a, const struct kof_dsrc_item *b);
struct kof_form *kof_dsrc_form_resolve(const struct kof_dsrc *d, const struct kof_dsrc_report *r, int *nerr, int *has);

#endif /* KOFENG_DIAGSRC_INT_H */
