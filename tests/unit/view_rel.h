/*
 * view_rel.h - GIVE BACK THE TABLES OF A VIEW A TEST MADE THROUGH THE ENGINE'S PARSER TABLE (2026-12-02).
 *
 * The view of an ELF or a PE that the table's parse makes owns its section and segment tables (kof_view_ops, as a zip's or a PDF's does): the host
 * releases them when it is done with the object, and a test that calls the row's parse itself does the same, or the block is a leak.
 */
#ifndef KOFENG_TESTS_VIEW_REL_H
#define KOFENG_TESTS_VIEW_REL_H

#include "../../libkofeng/analyzers/parsers/kofformat.h"

static inline void view_rel(const struct kof_obj_ctx *ctx, void *view)
{
	const struct kof_view_ops *o = ctx && view ? kof_view_ops_of(ctx->format) : NULL;

	if (o)
		o->release(view);
}

/* A test that keeps ONE view in a static buffer and parses a new object into it each time (and reads the previous one until then): the view of the last parse
 * is given back when the next one starts. */
struct view_held {
	int     on;
	uint8_t fmt;
};

static inline void view_held_drop(struct view_held *h, void *view)
{
	const struct kof_view_ops *o = h->on ? kof_view_ops_of(h->fmt) : NULL;

	if (o)
		o->release(view);
	h->on = 0;
}

static inline void view_held_set(struct view_held *h, const struct kof_obj_ctx *ctx)
{
	h->on = 1;
	h->fmt = ctx->format;
}

#endif /* KOFENG_TESTS_VIEW_REL_H */
