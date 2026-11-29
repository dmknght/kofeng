/* See kofself.h. The shared half: identity of a given image, and the two answers. */

#include <stdio.h>
#include <string.h>

#include <kofhash.h>

#include "kofself.h"

int kof_self_hash_stream(void *stream, uint8_t out[32])
{
	FILE *f = stream;
	struct kof_sha256 h;
	unsigned char buf[65536];
	size_t n;

	if (!f)
		return 0;
	khash_sha256_init(&h);
	while ((n = fread(buf, 1, sizeof buf, f)) > 0)
		khash_sha256_update(&h, buf, n);
	if (ferror(f))
		return 0;
	khash_sha256_final(&h, out);
	return 1;
}

/* The SHA-256 of a file's bytes. 1 on success. */
static int hash_file(const char *path, uint8_t out[32])
{
	FILE *f = fopen(path, "rb");
	int ok;

	if (!f)
		return 0;
	ok = kof_self_hash_stream(f, out);
	fclose(f);
	return ok;
}

void kof_self_set(struct kof_self *out, const struct kof_fid *fid, const uint8_t sha256[32], const char *path,
		  uint32_t pid, uint64_t start_time)
{
	memset(out, 0, sizeof *out);
	out->fid = *fid;
	memcpy(out->sha256, sha256, sizeof out->sha256);
	out->pid = pid;
	out->start_time = start_time;
	if (path && strlen(path) < sizeof out->path)
		memcpy(out->path, path, strlen(path) + 1);
	out->valid = 1;
}

int kof_self_from(const char *path, uint32_t pid, uint64_t start_time, struct kof_self *out)
{
	if (!out)
		return 0;
	memset(out, 0, sizeof *out);
	out->pid = pid;
	out->start_time = start_time;
	if (!path || !path[0] || strlen(path) >= sizeof out->path)
		return 0;
	memcpy(out->path, path, strlen(path) + 1);
	if (!kof_fid_of(path, &out->fid) || !hash_file(path, out->sha256))
		return 0;
	out->valid = 1;
	return 1;
}

int kof_self_is_proc(const struct kof_self *self, uint32_t pid, uint64_t start_time)
{
	/* The process key, both halves: a pid alone is reused. */
	return self && self->pid && self->pid == pid && self->start_time == start_time;
}

static int same_fid(const struct kof_fid *a, const struct kof_fid *b)
{
	return !memcmp(a->volume, b->volume, sizeof a->volume) && !memcmp(a->node, b->node, sizeof a->node) &&
	       a->size == b->size && a->written == b->written && a->born == b->born;
}

int kof_self_is_file(const struct kof_self *self, const char *path)
{
	struct kof_fid f;
	uint8_t h[32];
	int at_self_path;

	if (!self || !self->valid || !path || !path[0])
		return KOF_SELF_NO;
	at_self_path = !strcmp(path, self->path);
	if (!kof_fid_of(path, &f) || !same_fid(&f, &self->fid))
		return at_self_path ? KOF_SELF_REPLACED : KOF_SELF_NO;
	/* The identity matches: the content must too (a file rewritten in place keeps its node). */
	if (!hash_file(path, h) || memcmp(h, self->sha256, sizeof h))
		return KOF_SELF_REPLACED;
	return KOF_SELF_YES;
}

size_t kof_self_describe(const struct kof_self *self, char *buf, size_t cap)
{
	uint64_t dev = 0, ino = 0;
	int n;

	if (!cap)
		return 0;
	if (!self || !self->valid) {
		n = snprintf(buf, cap, "self not identified");
		return n < 0 ? 0 : (size_t)n < cap ? (size_t)n : cap - 1;
	}
	memcpy(&dev, self->fid.volume, sizeof dev);
	memcpy(&ino, self->fid.node, sizeof ino);
	n = snprintf(buf, cap, "%s volume %llx node %llu size %llu sha256 %02x%02x%02x%02x%02x%02x%02x%02x pid %u start %llu",
		     self->path, (unsigned long long)dev, (unsigned long long)ino, (unsigned long long)self->fid.size,
		     self->sha256[0], self->sha256[1], self->sha256[2], self->sha256[3], self->sha256[4], self->sha256[5],
		     self->sha256[6], self->sha256[7], self->pid, (unsigned long long)self->start_time);
	return n < 0 ? 0 : (size_t)n < cap ? (size_t)n : cap - 1;
}
