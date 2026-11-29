/*
 * wca_int.h - what the Windows CA collectors share (wca_st.c, wca_st2.c, wca_rows.c): the source's answers
 * copied into plain lists, the row builder, and the spec-driven reader most registry mechanisms are.
 * Host-pure: no windows.h.
 */
#ifndef KOFGRILLE_WCA_INT_H
#define KOFGRILLE_WCA_INT_H

#include <stddef.h>
#include <stdint.h>

#include "wca.h"

#define WCA_PATH 2048
#define WCA_MAX_HIVES 256

struct wval {
	char    *name;
	uint32_t type;
	uint8_t *data;
	uint32_t len;
};

struct wvals {
	struct wval *v;
	uint32_t     n, cap;
	int64_t      lw;         /* the key's LastWriteTime */
	int          st;         /* the source's status */
};

struct wnames {
	char   **n;
	uint32_t cnt, cap;
};

struct whives {
	struct kofw_ca_hive h[WCA_MAX_HIVES];
	uint32_t            n;
};

void wca_hives(const struct kofw_ca_req *rq, struct whives *out);
const struct kofw_ca_hive *wca_machine(const struct whives *hv);

int  wca_values(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *key, struct wvals *out);
void wca_vals_free(struct wvals *v);
const struct wval *wca_find(const struct wvals *v, const char *name);
int  wca_subkeys(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *key, struct wnames *out);
void wca_names_free(struct wnames *n);
/* A value as text: strings as they are, a MULTI_SZ joined with "|", numbers in decimal, bytes in hex (64 at
 * most, then "..."). */
size_t wca_val_text(const struct wval *v, char *out, size_t cap);
/* `a` + "\\" + `b` into out. Returns the length, 0 (out "") when it does not fit. */
size_t wca_keycat(char *out, size_t cap, const char *a, const char *b);
/* "HKLM\key", "HKU\<sid>\key", "HKU\<sid>_Classes\key". */
size_t wca_loc(const struct kofw_ca_hive *h, const char *key, char *out, size_t cap);
/* `in` expanded as the hive's user sees it. */
void wca_expand(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *in, char *out, size_t cap);

struct wca_row_in {
	const struct kofw_ca_hive *h;   /* NULL for a file outside any hive */
	uint16_t    att;
	uint32_t    flags;
	uint8_t     source;
	const char *mech, *key, *name, *raw, *cmd, *target, *location;
	int64_t     lw;
};
/* One persistence row. `key` and `h` make the location, unless `location` is given (a file). The command is
 * `cmd` when given, else `raw` expanded. Returns the row or KOF_CA_NONE. */
uint32_t wca_row(const struct kofw_ca_req *rq, const struct wca_row_in *in);

/* The spec most registry mechanisms are: which hives, which key, what to read there. */
enum { WS_ALL = 1, WS_VALUE, WS_SUB_VALUE, WS_MULTI, WS_SUB_ALL };
enum { WH_M = 1, WH_U = 2, WH_C = 4 };
struct wspec {
	uint8_t     hives;     /* WH_* */
	uint8_t     mode;      /* WS_* */
	uint16_t    att;
	const char *key;
	const char *value;     /* WS_VALUE, WS_SUB_VALUE, WS_MULTI */
};
uint32_t wca_spec(const struct kofw_ca_req *rq, const char *mech, const struct wspec *s, size_t n);

/* The DLL or program registered for a CLSID: the user's classes first, then the machine's (how COM looks it
 * up). 1 and out filled, 0 when no server is registered. `user` may be NULL. */
int wca_clsid_server(const struct kofw_ca_req *rq, const struct whives *hv, const struct kofw_ca_hive *user,
		     const char *clsid, char *out, size_t cap);

/* Every file under a directory (recursively when `deep`), through the source. */
typedef void (*wca_file_fn)(const struct kofw_ca_req *rq, void *u, const char *path, const struct kofw_ca_dirent *e);
void wca_files(const struct kofw_ca_req *rq, const char *dir, int deep, wca_file_fn fn, void *u);

#endif /* KOFGRILLE_WCA_INT_H */
