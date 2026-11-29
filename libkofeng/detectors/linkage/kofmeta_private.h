/*
 * kofmeta_private.h - what the two units of the metadata vocabulary share (kofmeta.c: the tables, the accessors and the query;
 * kofmeta_text.c: a number as a person reads it and the words of a list that are not the enum's). Not installed, not part of the surface.
 */
#ifndef KOFENG_KOFMETA_PRIVATE_H
#define KOFENG_KOFMETA_PRIVATE_H

#include <stdint.h>
#include <string.h>

/* A real attribute's 64 bits and the double they are (kofmeta.h: struct kof_meta_attr.real). */
static inline double kof_meta_real_of(uint64_t bits)
{
	double d;

	memcpy(&d, &bits, sizeof d);
	return d;
}

static inline uint64_t kof_meta_bits_of(double d)
{
	uint64_t b;

	memcpy(&b, &d, sizeof b);
	return b;
}

#endif /* KOFENG_KOFMETA_PRIVATE_H */
