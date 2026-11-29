/*
 * ca_anom.h - the anomaly APIs of CA: rows in, finding rows out. SEPARATE FROM COLLECTION: nothing here
 * reads the machine; every function judges the model's rows (and the engine's results recorded in it) and
 * adds findings with their evidence pointers (entity, row, field) and their evidence class.
 *
 * THE CLASSES (design.md sec. 9). 1 an invariant of the OS or the filesystem is broken; 2 an object
 * contradicts itself (a claim against a fact of its own); 3 the value is rare or out of line ON THIS HOST,
 * computed at run time from this host's own rows; 4 knowledge data (the engine's database). No rule here
 * holds a list of names that decides a finding: where a rule names places or words, they are the
 * mechanism's own definition, never "known bad".
 *
 * Every threshold is a field of struct kof_ca_params (defaults and TODO(owner) in camodel.c), and the report
 * prints the values a run used.
 *
 * Each function returns the number of findings it added.
 */
#ifndef KOFORBIT_CA_CA_ANOM_H
#define KOFORBIT_CA_CA_ANOM_H

#include <stddef.h>
#include <stdint.h>

#include "camodel.h"

struct kof_ca_anom_req {
	struct kof_ca_model *m;
};

/* P-*: deleted or memfd executable, name against executable, kernel-thread disguise, root running code
 * others may write, look-alike names, parent younger than child, environment loading a foreign ELF, a
 * tracer that is not the parent, capabilities of an unowned program, the process only the pid probe saw. */
uint32_t kof_ca_anom_process(const struct kof_ca_anom_req *rq);

/* M-*: one region, called by the live sweep as soon as the region's bytes have passed (the memory scan
 * calls the anomaly API through its callback; there is no second walk). */
struct kof_ca_region_anom_req {
	struct kof_ca_model *m;
	uint32_t             region;
};
uint32_t kof_ca_anom_region(const struct kof_ca_region_anom_req *rq);

/* T-*: a thread that starts in memory no file holds. */
uint32_t kof_ca_anom_thread(const struct kof_ca_anom_req *rq);
/* S-*: startup entries. */
uint32_t kof_ca_anom_startup(const struct kof_ca_anom_req *rq);
/* F-* and A-H*: files and their attributes. */
uint32_t kof_ca_anom_file(const struct kof_ca_anom_req *rq);
/* TS-*: what the metadata of this phase shows about time (design.md P5b). */
uint32_t kof_ca_anom_time(const struct kof_ca_anom_req *rq);
/* N-*: sockets. */
uint32_t kof_ca_anom_net(const struct kof_ca_anom_req *rq);
/* K-*: kernel modules. */
uint32_t kof_ca_anom_kmod(const struct kof_ca_anom_req *rq);
/* E-*: what the engine said about an object the model points at. */
uint32_t kof_ca_anom_engine(const struct kof_ca_anom_req *rq);

/* ---- the predicates the rules share, exposed so they are tested on their own ---------------------------- */

/* A name holds what a listing hides or renders as something else: a control character, a Unicode format
 * character (bidi controls, zero width), a space that is not U+0020, a trailing space or dot, a name of
 * dots only, or bytes that are not UTF-8. 1 and the reason in `why`. */
int kof_ca_name_hidden(const char *name, char *why, size_t cap);
/* The name with every hidden character of kof_ca_name_hidden removed (what a reader sees). */
size_t kof_ca_name_visible(const char *name, char *out, size_t cap);
/* Levenshtein distance of two byte strings, cut at `max`+1. */
uint32_t kof_ca_edit_distance(const char *a, const char *b, uint32_t max);
/* The first bytes are an executable's: ELF, MZ, or "#!". */
int kof_ca_magic_exec(const uint8_t magic[16]);

#endif /* KOFORBIT_CA_CA_ANOM_H */
