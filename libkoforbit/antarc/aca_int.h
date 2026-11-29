/*
 * aca_int.h - what the Linux CA collectors share (aca_startup.c, aca_startup2.c): the bounded reads under
 * the request's root, the row builder, and the crontab line reader (tested directly).
 */
#ifndef KOFANTARC_ACA_INT_H
#define KOFANTARC_ACA_INT_H

#include <stddef.h>
#include <stdint.h>

#include "aca.h"
#include "cautil.h"

#define ACA_PATH 4096

struct aca_row_in {
	uint16_t    att;
	uint32_t    flags;
	const char *mech, *location, *name, *raw, *cmdline, *target, *user;
};

/* Read a file under the fs root; a gap for anything but "not there". 0 on success. */
int aca_read(const struct kofa_ca_req *rq, const char *path, const char *who, struct kof_ca_text *t);
/* 'f' regular, 'd' directory, 'l' link, 'o' other, 0 absent (lstat under the fs root). */
int aca_kind(const struct kofa_ca_req *rq, const char *path);
/* A directory under the fs root, sorted; a gap for anything but "not there". 0 on success. */
int aca_list(const struct kofa_ca_req *rq, const char *dir, const char *who, struct kof_ca_dir *d);
/* One persistence row; its carrier file row is named by `location`. Returns 1 when added. */
uint32_t aca_row(const struct kofa_ca_req *rq, const struct aca_row_in *in);

struct aca_cron {
	const char *when, *user, *cmd;
	size_t      when_n, user_n, cmd_n;
};
int aca_cron_line(const char *s, size_t n, int sys, struct aca_cron *out);

#endif /* KOFANTARC_ACA_INT_H */
