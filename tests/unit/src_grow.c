/*
 * src_grow - kof_src_grow answers the writable block of a source that owns its heap alone, grown in place, and
 * refuses every source that something else can be looking at (COPY-MERGE: a later push into a child grew a new
 * buffer and copied the old one into it; a child that owns its block is realloc'd instead).
 *
 * Asserted: the bytes survive a growth and `produced` follows the length (what on_free gives back at the end);
 * a length equal to the current one answers the block as it is (a patch inside the child copies nothing); and
 * NULL, with the source untouched, for a shorter length, a second reference (a window of it, a walk stack), a
 * borrow, a source nobody charged (no on_free) and a window.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../libkofeng/scanners/objsrc.h"

static int fails;
static uint64_t given;

#define CHECK(c) do { if (!(c)) { printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void on_free(void *arg, uint64_t produced)
{
	(void)arg;
	given += produced;
}

static struct kof_objsrc *heap_of(uint64_t n, int charged)
{
	uint8_t *b = malloc((size_t)n);
	struct kof_objsrc *s;

	if (!b)
		return NULL;
	memset(b, 0x5a, (size_t)n);
	s = kof_src_heap(b, n);
	if (s && charged)
		kof_src_on_free(s, on_free, NULL);
	return s;
}

int main(void)
{
	struct kof_objsrc *s, *w;
	uint8_t *p;
	uint64_t i;
	static const uint8_t lit[4] = { 1, 2, 3, 4 };

	/* grows in place: bytes kept, length and the account follow */
	s = heap_of(100, 1);
	CHECK(s != NULL);
	p = kof_src_grow(s, 100);
	CHECK(p != NULL && p == kof_src_buf(s).p);               /* same length: the block itself, no realloc */
	p = kof_src_grow(s, 5000);
	CHECK(p != NULL);
	CHECK(kof_src_buf(s).n == 5000 && kof_src_buf(s).p == p);
	for (i = 0; p && i < 100; i++)
		CHECK(p[i] == 0x5a);
	kof_src_unref(s);
	CHECK(given == 5000);                                    /* the growth is given back with the rest */

	/* refused, and the source is as it was */
	s = heap_of(64, 1);
	CHECK(kof_src_grow(s, 10) == NULL);                      /* shorter */
	CHECK(kof_src_buf(s).n == 64);
	w = kof_src_window(s, 8, 16);
	CHECK(w != NULL);
	CHECK(kof_src_grow(s, 128) == NULL);                     /* a window holds it: a realloc would move it under the window */
	CHECK(kof_src_grow(w, 32) == NULL);                      /* a window owns no block */
	kof_src_unref(w);
	CHECK(kof_src_grow(s, 128) != NULL);                     /* the window is gone: alone again */
	kof_src_unref(s);

	s = heap_of(64, 0);
	CHECK(kof_src_grow(s, 128) == NULL);                     /* nobody charged it: the caller would be charging a stranger's bytes */
	kof_src_unref(s);

	s = kof_src_borrow(lit, sizeof lit);
	CHECK(kof_src_grow(s, 8) == NULL);                       /* not ours to move */
	kof_src_unref(s);

	CHECK(kof_src_grow(NULL, 8) == NULL);

	printf("%s\n", fails ? "src_grow: FAIL" : "src_grow: ok");
	return fails ? 1 : 0;
}
