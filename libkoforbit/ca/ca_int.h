/*
 * ca_int.h - what the CA units of this directory share and nothing outside it calls: the finding builder the
 * rules use, and the questions about a file row several rules ask.
 */
#ifndef KOFORBIT_CA_CA_INT_H
#define KOFORBIT_CA_CA_INT_H

#include <stddef.h>
#include <stdint.h>

#include "camodel.h"
#include "ca_anom.h"

/* A finding with up to 6 evidence pointers, written as a list of (entity, id, field) triples. */
struct ca_fd {
	const char *rule, *title, *technique;
	uint16_t    att;
	uint8_t     cls;
	uint8_t     ent;
	uint32_t    id;
	uint32_t    prevalence;
	char        why[512];
	struct kof_ca_ev ev[6];
	uint32_t    n_ev;
};

void     ca_fd_ev(struct ca_fd *f, uint8_t ent, uint32_t id, const char *field);
uint32_t ca_fd_add(struct kof_ca_model *m, const struct ca_fd *f);

const struct kof_ca_file *ca_file(const struct kof_ca_model *m, uint32_t id);
/* The directory row of a file: its parent, or the row of its path's directory when one was collected. */
uint32_t ca_dir_of(const struct kof_ca_model *m, uint32_t file);
/* The model holds a package database (so "no package owns it" means something). */
int ca_have_packages(const struct kof_ca_model *m);
/* The host platform (KOF_PLAT_*), from the host row; 0 unknown. */
uint8_t ca_platform(const struct kof_ca_model *m);
/* A principal other than root may write the file / replace a file in the directory (POSIX rows only). */
int ca_other_writes_file(const struct kof_ca_file *f);
int ca_other_writes_dir(const struct kof_ca_file *d);
/* The extension of a basename after its last dot ("" when none or a dot-file), lower-cased into out. */
void ca_ext(const char *base, char *out, size_t cap);

#endif /* KOFORBIT_CA_CA_INT_H */
