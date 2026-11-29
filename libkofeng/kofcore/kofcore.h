/*
 * kofcore.h - bounded buffer primitives shared by parser, loader and matcher.
 *
 * Internal to libkofeng; signature modules never see this.
 *
 * Every read of untrusted data goes through kof_slice() or the kof_rd_*()
 * helpers. No caller performs pointer arithmetic or its own bounds check.
 * That single rule removes the dominant bug class in binary parsers: an
 * "off + len" that wraps, passes a naive comparison, and reads out of range.
 * The arithmetic here is written so it cannot wrap.
 *
 * The helpers assemble scalars byte by byte rather than casting, so unaligned
 * offsets into an mmap are safe and byte order is explicit at every call.
 */

#ifndef KOFENG_KOFCORE_H
#define KOFENG_KOFCORE_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

typedef struct {
	const uint8_t *p;
	uint64_t       n;
} kof_buf;

static inline kof_buf kof_buf_make(const void *p, uint64_t n)
{
	kof_buf b;
	b.p = (const uint8_t *)p;
	b.n = p ? n : 0;
	return b;
}

/*
 * True if [off, off+len) lies inside b. Written as "len <= n - off" after
 * establishing "off <= n", so no addition is performed and nothing can wrap.
 */
static inline int kof_in_range(kof_buf b, uint64_t off, uint64_t len)
{
	if (off > b.n)
		return 0;
	return len <= b.n - off;
}

/* Sub-range, or a zero length buffer if the range is not contained. */
static inline kof_buf kof_slice(kof_buf b, uint64_t off, uint64_t len)
{
	kof_buf out;
	out.p = NULL;
	out.n = 0;
	if (!kof_in_range(b, off, len))
		return out;
	out.p = b.p + off;
	out.n = len;
	return out;
}

/*
 * Scalar reads. Each returns 1 and stores through out on success, or returns 0
 * and leaves out untouched. The caller decides what a failed read means; for a
 * parser it is usually a truncation anomaly rather than a fatal error.
 *
 * be selects big endian when non-zero.
 */

static inline int kof_rd_u8(kof_buf b, uint64_t off, uint8_t *out)
{
	if (!kof_in_range(b, off, 1))
		return 0;
	*out = b.p[off];
	return 1;
}

static inline int kof_rd_u16(kof_buf b, uint64_t off, int be, uint16_t *out)
{
	const uint8_t *q;
	if (!kof_in_range(b, off, 2))
		return 0;
	q = b.p + off;
	/* Assemble in uint32_t and narrow once: a uint16_t sub-expression is
	 * promoted to int by the usual arithmetic conversions, and assigning
	 * that back would be an implicit narrowing the build treats as an
	 * error. Being explicit here keeps the strict flags meaningful. */
	*out = (uint16_t)(be ? (((uint32_t)q[0] << 8) | (uint32_t)q[1])
			     : (((uint32_t)q[1] << 8) | (uint32_t)q[0]));
	return 1;
}

static inline int kof_rd_u32(kof_buf b, uint64_t off, int be, uint32_t *out)
{
	const uint8_t *q;
	if (!kof_in_range(b, off, 4))
		return 0;
	q = b.p + off;
	*out = be ? ((uint32_t)q[0] << 24 | (uint32_t)q[1] << 16 |
		     (uint32_t)q[2] << 8  | (uint32_t)q[3])
		  : ((uint32_t)q[3] << 24 | (uint32_t)q[2] << 16 |
		     (uint32_t)q[1] << 8  | (uint32_t)q[0]);
	return 1;
}

static inline int kof_rd_u64(kof_buf b, uint64_t off, int be, uint64_t *out)
{
	uint32_t lo, hi;
	if (be) {
		if (!kof_rd_u32(b, off, 1, &hi) ||
		    !kof_rd_u32(b, off + 4, 1, &lo))
			return 0;
	} else {
		if (!kof_rd_u32(b, off, 0, &lo) ||
		    !kof_rd_u32(b, off + 4, 0, &hi))
			return 0;
	}
	*out = ((uint64_t)hi << 32) | lo;
	return 1;
}

/*
 * Little-endian reads where a short buffer means 0. For a parser that has
 * already decided a truncated field is a no-op rather than an error (it checks
 * the result against a bound it knows, or the field is advisory). Where a
 * failed read has to be told from a stored 0, use kof_rd_u16/32/64.
 */
static inline uint16_t kof_rd16_or0(kof_buf b, uint64_t off)
{
	uint16_t v = 0;

	(void)kof_rd_u16(b, off, 0, &v);
	return v;
}

static inline uint32_t kof_rd32_or0(kof_buf b, uint64_t off)
{
	uint32_t v = 0;

	(void)kof_rd_u32(b, off, 0, &v);
	return v;
}

static inline uint64_t kof_rd64_or0(kof_buf b, uint64_t off)
{
	uint64_t v = 0;

	(void)kof_rd_u64(b, off, 0, &v);
	return v;
}

/*
 * Little-endian load and store through a raw pointer. UNCHECKED: the caller has
 * already established that the bytes are there (a decompressor that tested its
 * window, a cipher walking a block it sized). Where the range is not known, use
 * kof_rd_u16/32/64 above. One spelling, because the same four-line shift chain
 * had been written in a dozen decompressors, each a place to get one shift wrong.
 */
static inline uint16_t kof_ld_le16(const uint8_t *p)
{
	return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static inline uint32_t kof_ld_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t kof_ld_le64(const uint8_t *p)
{
	return (uint64_t)kof_ld_le32(p) | ((uint64_t)kof_ld_le32(p + 4) << 32);
}

static inline void kof_st_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static inline void kof_st_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline void kof_st_le64(uint8_t *p, uint64_t v)
{
	kof_st_le32(p, (uint32_t)v);
	kof_st_le32(p + 4, (uint32_t)(v >> 32));
}

/*
 * Arithmetic on values that came out of a file.
 *
 * Every one of these was written inline several times before it was written once,
 * and the copies were not all the same: the rounding in the database loader could
 * overflow and could divide by zero, while the one in the PE collector could not.
 * Two implementations of one idea is one implementation and one bug waiting for
 * the input that tells them apart.
 */
static inline uint64_t kof_sat_add(uint64_t a, uint64_t b)
{
	return (a > UINT64_MAX - b) ? UINT64_MAX : a + b;
}

/* Round up to a multiple of `a`. An alignment of zero rounds to itself rather
 * than dividing by it, because alignments are read from files too. */
static inline uint64_t kof_round_up(uint64_t v, uint64_t a)
{
	uint64_t r;

	if (a == 0)
		return v;
	r = v % a;
	return r ? kof_sat_add(v, a - r) : v;
}

/*
 * FNV-1a over bytes.
 *
 * Not a checksum and not a security property: it exists so a name can be compared
 * and bucketed without keeping the string, and so a comparison stays right when
 * the stored copy of the name was cut short. Split into a step so a caller reading
 * a NUL terminated name out of a bounded buffer can feed it one byte at a time
 * without first copying it somewhere.
 */
#define KOF_HASH_INIT  2166136261u
#define KOF_HASH_PRIME 16777619u        /* also a polynomial hash's radix: see the mutation window */

static inline uint32_t kof_hash_step(uint32_t h, uint8_t c)
{
	return (h ^ c) * KOF_HASH_PRIME;
}

static inline uint32_t kof_hash_bytes(const void *p, uint64_t n)
{
	const uint8_t *b = (const uint8_t *)p;
	uint32_t h = KOF_HASH_INIT;
	uint64_t i;

	for (i = 0; i < n; i++)
		h = kof_hash_step(h, b[i]);
	return h;
}

/*
 * THE SLOT OF A 64-BIT KEY in a table of up to 2^32 slots: the top 32 bits of the Fibonacci product (the multiplier 2^64 / phi spreads a key's low bits, which a
 * `key & mask` would keep, over the whole word). The caller masks it by its capacity. One spelling of the multiplier: eight tables had written it out, each
 * a place to get a digit wrong (libgenome/phenotype's text route is the first to read this one).
 * It kept 24 bits (G15): a table of 2^25 slots took every key to a home in its first 2^24, the second half was only ever reached by probing past a full first, and
 * a table that needs 2^25 slots - 16 million keys - was quadratic. Only the text route's relation layer reads it; where a key sits in its table moves, and no answer
 * depends on that (the keys are looked up, never walked).
 */
static inline uint32_t kof_hash64_slot(uint64_t k)
{
	return (uint32_t)((k * 0x9e3779b97f4a7c15ull) >> 32);
}

/*
 * The same FNV-1a at 64 bits, for the tables that key on it (the fridge, the
 * collectors' seen-sets). Zero is not a key there - a table uses it for an empty
 * slot - so `kof_hash64_nz` maps it away.
 *
 * KOF_HASH64_INIT IS NOT THE STANDARD FNV-64 OFFSET BASIS (14695981039346656037).
 * It is the constant the tree has always used - one digit short - and it is kept
 * because the fridge writes these keys into its cache file: changing it would
 * discard every verdict a user has cached. It spreads exactly as well.
 */
#define KOF_HASH64_INIT 1469598103934665603ull

static inline uint64_t kof_hash64_step(uint64_t h, uint8_t c)
{
	return (h ^ c) * 1099511628211ull;
}

static inline uint64_t kof_hash64_update(uint64_t h, const void *p, uint64_t n)
{
	const uint8_t *b = (const uint8_t *)p;
	uint64_t i;

	for (i = 0; i < n; i++)
		h = kof_hash64_step(h, b[i]);
	return h;
}

static inline uint64_t kof_hash64_bytes(const void *p, uint64_t n)
{
	return kof_hash64_update(KOF_HASH64_INIT, p, n);
}

/* A NUL terminated string, no copy. */
static inline uint64_t kof_hash64_str(const char *s)
{
	uint64_t h = KOF_HASH64_INIT;

	for (; *s; s++)
		h = kof_hash64_step(h, (uint8_t)*s);
	return h;
}

static inline uint64_t kof_hash64_nz(uint64_t h)
{
	return h ? h : 1ull;
}

/*
 * How much of [off, off+len) is inside an object of `size` bytes. Zero if none.
 *
 * Clipping, not rejecting, and that is a decision rather than a convenience: a
 * range is normally computed from header fields, and an expression like
 * "sec->size - 0x40" underflows to something enormous on a small section.
 * Clipping turns that into a wrongly sized range, which a fixture catches;
 * rejecting turns it into a silent no-match, which nothing catches.
 *
 * kof_slice is the other half of the same question and answers it the other way:
 * it refuses a range that is not wholly inside, because a caller asking for a
 * struct wants the struct or nothing. Here the caller wants whatever is there.
 *
 * Saturating, since both arguments may be hostile and their sum may not fit.
 */
static inline uint64_t kof_clip_len(uint64_t size, uint64_t off, uint64_t len)
{
	uint64_t end;

	if (len == 0 || off >= size)
		return 0;
	end = kof_sat_add(off, len);
	if (end > size)
		end = size;
	return end - off;
}

/*
 * CRC-32, the usual reflected polynomial, a byte at a time.
 *
 * The bit-at-a-time version this replaces was eight shifts and a branch per byte,
 * and it was the entire cost of loading a database: 9.6ms of a 10.5ms load of a
 * 1.1MB pack, against under 1ms for mapping it, validating four thousand modules
 * and copying every table out of it. Everything the pack format was designed to
 * remove had already been removed; what was left was this loop. It is 1.9ms now.
 *
 * A nibble table was tried first, on the reasoning that 64 bytes fits one cache
 * line and this is an inline function whose table each translation unit gets its
 * own copy of. Measured, it was 3.7ms against 1.9ms for the byte table, and the
 * space it saves is 1KB in the three files that use this - the wrong side of the
 * trade in both directions.
 *
 * Same polynomial, same initial and final inversion, so the values are bit for bit
 * what the old loop produced - verified over every length to 1024 and 200000 random
 * buffers, and against the standard check value below. That is not a detail: the
 * checksum is written into every pack, and a faster CRC that disagreed would reject
 * every database already built.
 *
 * kof_crc32("123456789", 9) == 0xCBF43926
 *
 * An integrity check against corruption and wrong-file mistakes, not a security
 * boundary. Anything that must resist tampering gets signed instead.
 */
static inline uint32_t kof_crc32_cont(uint32_t prev, const void *data, uint64_t len)
{
	static const uint32_t tab[256] = {
		0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau,
		0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
		0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u,
		0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
		0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu,
		0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
		0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu,
		0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
		0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u,
		0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
		0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u,
		0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
		0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u,
		0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
		0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u,
		0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
		0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au,
		0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
		0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u,
		0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
		0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu,
		0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
		0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu,
		0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
		0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u,
		0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
		0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u,
		0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
		0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u,
		0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
		0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u,
		0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
		0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au,
		0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
		0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u,
		0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
		0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu,
		0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
		0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu,
		0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
		0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u,
		0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
		0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u,
		0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
		0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u,
		0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
		0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u,
		0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
		0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au,
		0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
		0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u,
		0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
		0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu,
		0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
		0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu,
		0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
		0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u,
		0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
		0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u,
		0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
		0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u,
		0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
		0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u,
		0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du
	};
	const uint8_t *p = (const uint8_t *)data;
	uint32_t crc = ~prev;
	uint64_t i;

	for (i = 0; i < len; i++)
		crc = (crc >> 8) ^ tab[(crc ^ p[i]) & 0xffu];
	return ~crc;
}

/* The same value over a buffer in one call, and over several in pieces:
 * kof_crc32_cont(kof_crc32_cont(0, a, na), b, nb) == kof_crc32(a || b). The database
 * index (databases/pack/dbkix.c) checks a filter it reads in chunks. */
static inline uint32_t kof_crc32(const void *data, uint64_t len)
{
	return kof_crc32_cont(0, data, len);
}

/*
 * strdup with an explicit length, spelled out.
 *
 * POSIX has strdup and this tree builds as strict ISO C11 - the same reason the
 * loaders use stat() rather than fstat(fileno()). The length is explicit because
 * every caller already has it and the alternative was a second wrapper that only
 * called strlen.
 */
/*
 * ONE HEX DIGIT, OR -1.
 *
 * There were SEVEN of these: two spelled hexval, one hexdig, one codec_hexv,
 * one hex_digit returning a flag and writing through a pointer, one table
 * driven hex_val, and a handful of open-coded (c | 0x20) - 'a' + 10 that had
 * each made their own decision about what to accept. Byte for byte the same
 * answer from most of them, which is the kind of duplication that survives
 * because nothing ever disagrees - until one of them is fixed.
 *
 * THE TABLE AND NOT THE THREE RANGE TESTS, for the reason the normaliser
 * measured before this moved here: unhex_range's outer loop asks this once per
 * byte of every file scanned, binary is essentially random with respect to "is
 * this a hex digit", so the branch predictor loses on most bytes and the cost
 * is the mispredict rather than the comparison. Measured with callgrind over
 * 120 system binaries (109 MB), that loop was 7.82% of the whole scan - 1.03
 * billion instructions - before the table.
 *
 * STORED AS value+1 SO THAT ZERO MEANS "NOT HEX", which is what lets the table
 * be written with designated initialisers: every byte nobody names stays 0,
 * rather than 256 hand-written entries that would eventually disagree with the
 * function they replace.
 *
 * Its own copy per translation unit, on the same trade kof_crc32 above takes
 * and for the same reason - 256 bytes against a call and no constant folding.
 */
/*
 * ASCII LOWER CASE WITHOUT A COMPARE OR A BRANCH.
 *
 * `ge` carries bit 7 once the byte reaches 'A', `gt` once it passes 'Z', and
 * `~c` drops anything with the high bit already set - so only the upper-case
 * letters keep bit 7, and shifted down two it is the 0x20 that lowers them.
 * The same arithmetic swar_lower does four bytes at a time in the matcher.
 *
 * HERE RATHER THAN IN EACH CALLER, because a bit formula copied into two files
 * is two things to get subtly wrong. Checked against
 * `(c >= 'A' && c <= 'Z') ? c + 32 : c` on all 256 inputs.
 */
static inline uint8_t kof_lower_byte(uint8_t c)
{
	uint32_t x  = (uint32_t)c & 0x7fu;
	uint32_t ge = x + 0x3fu;
	uint32_t gt = x + 0x25u;

	return (uint8_t)(c | ((ge & ~gt & ~(uint32_t)c & 0x80u) >> 2));
}

/* The inverse fold: ASCII lower case letters to upper case, every other byte (the 0x80..0xff ones too) is itself. Added with the TEXT route's
 * move off toupper(), which reads the locale; checked against `(c >= 'a' && c <= 'z') ? c - 32 : c` on all 256 inputs (tests/lib/genome/core_bytes.c). */
static inline uint8_t kof_upper_byte(uint8_t c)
{
	return (uint8_t)(c - ((uint8_t)(c - 'a') < 26u ? 0x20u : 0u));
}

/*
 * THE REST OF THE BYTE CLASSES, AND THEY LIVE HERE FOR THE SAME REASON
 * kof_lower_byte DOES.
 *
 * A parser that spells "is this printable" as `c >= 0x20 && c < 0x7f` is
 * writing two comparisons and a branch where one unsigned compare does: the
 * subtraction wraps for everything below the range, so the upper bound checks
 * both ends. Spelled out at each call site it was also eleven separate copies
 * of the digit test and a dozen of the letter test, which is a dozen places to
 * get an edge wrong and no single place to make it faster.
 *
 * These are the classes the parsers and the normaliser actually ask for.
 * Anything needing a different set builds it from these rather than open-coding
 * another range.
 */
static inline int kof_is_print(uint8_t c)
{
	return (uint8_t)(c - 0x20u) < 0x5fu;
}

static inline int kof_is_digit(uint8_t c)
{
	return (uint8_t)(c - '0') < 10u;
}

/*
 * `c | 0x20` AND NOT kof_lower_byte, WHICH IS THE OPPOSITE CHOICE TO THE ONE
 * NEXT DOOR AND IS MEASURED.
 *
 * Setting bit 5 maps 'A'..'Z' onto 'a'..'z' and leaves 'a'..'z' alone, and the
 * only bytes it can land inside that range are those two - so as a TEST it is
 * exact, in three instructions against the seven the arithmetic fold costs.
 *
 * The instruction counts are static and real; the SCAN-WIDE difference between
 * the two spellings is not. Built on kof_lower_byte the whole scan measured
 * 15,083,375,967 Ir and this form measures 15,083,226,403 - 0.001%, which is
 * nothing. An earlier note here blamed a 1.24% regression on the fold; that
 * was wrong, the regression is elsewhere, and the cheaper form is kept only
 * because it is the simpler code.
 *
 * It is not a fold. `c | 0x20` turns '@' into '`' and '[' into '{', which is
 * why kof_lower_byte exists and why this cannot be used in its place.
 */
static inline int kof_is_alpha(uint8_t c)
{
	return (uint8_t)((c | 0x20u) - 'a') < 26u;
}

static inline int kof_is_alnum(uint8_t c)
{
	return kof_is_alpha(c) || kof_is_digit(c);
}

/* A byte that continues an identifier: [A-Za-z0-9_]. The one definition - the
 * pattern matcher's word boundary and the examiner's token view both ask it. */
static inline int kof_is_word_byte(uint8_t c)
{
	return kof_is_alnum(c) || c == '_';
}

/* Is `c` one of the bytes of the NUL-ended `set` (a short literal)? A NUL byte is in no set - strchr answers yes for the terminator, which made a NUL of a
 * text "a byte that continues the line" (G12) - and a NULL set holds none. A loop and not strchr: the set is a few bytes, so this inlines to a few compares, where
 * the library call was measured at 15% of the batch lexer (a call for every symbol byte of a text that is mostly symbols). The one definition: the lexers and the
 * TEXT route's language rows both ask it. */
static inline int kof_byte_in_set(uint8_t c, const char *set)
{
	if (c == 0 || !set)
		return 0;
	for (; *set; set++)
		if ((uint8_t)*set == c)
			return 1;
	return 0;
}

/*
 * The id of a debug note's field: the text after the last dot when there is one,
 * the whole string when there is not, CRC-32'd. The one definition - the engine
 * computes it per fact per object (scanners/objctx.c) and kverdict_fact_id
 * (kofeng.h) hands the same value to a host, so an id means one thing to both.
 */
static inline uint32_t kof_fact_id(const char *field)
{
	const char *dot;

	if (!field || !*field)
		return 0;
	dot = strrchr(field, '.');
	if (dot && dot[1])
		field = dot + 1;
	return kof_crc32(field, (uint64_t)strlen(field));
}

/* C isspace() in the "C" locale, for a byte: space, \t \n \v \f \r. */
static inline int kof_is_space_byte(uint8_t c)
{
	return c == ' ' || (uint8_t)(c - '\t') < 5u;
}

/* The blank of a SOURCE line: space, tab, newline, CR - not \v or \f. */
static inline int kof_is_blank_byte(uint8_t c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* Past the blanks of a SOURCE line (kof_is_blank_byte). */
static inline const char *kof_skip_blank(const char *p)
{
	while (kof_is_blank_byte((uint8_t)*p))
		p++;
	return p;
}

static inline int kof_hex_val(uint8_t c)
{
	static const uint8_t v1[256] = {
		['0'] =  1, ['1'] =  2, ['2'] =  3, ['3'] =  4, ['4'] =  5,
		['5'] =  6, ['6'] =  7, ['7'] =  8, ['8'] =  9, ['9'] = 10,
		['a'] = 11, ['b'] = 12, ['c'] = 13, ['d'] = 14, ['e'] = 15,
		['f'] = 16,
		['A'] = 11, ['B'] = 12, ['C'] = 13, ['D'] = 14, ['E'] = 15,
		['F'] = 16
	};

	return (int)v1[c] - 1;
}

/*
 * THE HEX DIGIT OF A NIBBLE: the write side of kof_hex_val, ONE table for both cases. Three writers had a table of their own - the literal writer's \x and \u escapes (lower case),
 * the lib's hex, url and escape encoders (upper case: what a pattern and a %XX are written in) and a digest's text (lower case) - and a fourth copy of a 16-letter string is a fourth
 * place for a letter to be wrong. Only the low four bits of `v` are read.
 */
static inline uint8_t kof_hex_digit(unsigned v, int upper)
{
	static const char t[] = "0123456789abcdef0123456789ABCDEF";

	return (uint8_t)t[(v & 15u) + (upper ? 16u : 0u)];
}

/*
 * ONE BYTE FROM TWO HEX DIGITS, or -1 when either is not a digit. The pairing
 * that kof_hex_val's callers all wrote out (high digit << 4 | low digit): the
 * lib's url decoder and the normaliser's "would this decode to text" test.
 */
static inline int kof_hex_byte(const uint8_t *p)
{
	int hi = kof_hex_val(p[0]), lo = kof_hex_val(p[1]);

	return (hi | lo) < 0 ? -1 : (hi << 4) | lo;
}

/*
 * ONE BASE64 DIGIT, OR -1. The standard alphabet only - no URL-safe '-' and
 * '_', because the two decoders this replaces did not take them either and
 * widening the alphabet here would quietly change what both of them accept.
 *
 * A table for the same reason kof_hex_val above is one: the normaliser asks it
 * of every byte of every object while it is looking for a run, and the five
 * range tests it replaces are five unpredictable branches on binary input.
 * Same value+1 trick, so the entries nobody names stay zero.
 */
static inline int kof_b64_val(uint8_t c)
{
	static const uint8_t v1[256] = {
		['A'] =  1, ['B'] =  2, ['C'] =  3, ['D'] =  4, ['E'] =  5,
		['F'] =  6, ['G'] =  7, ['H'] =  8, ['I'] =  9, ['J'] = 10,
		['K'] = 11, ['L'] = 12, ['M'] = 13, ['N'] = 14, ['O'] = 15,
		['P'] = 16, ['Q'] = 17, ['R'] = 18, ['S'] = 19, ['T'] = 20,
		['U'] = 21, ['V'] = 22, ['W'] = 23, ['X'] = 24, ['Y'] = 25,
		['Z'] = 26,
		['a'] = 27, ['b'] = 28, ['c'] = 29, ['d'] = 30, ['e'] = 31,
		['f'] = 32, ['g'] = 33, ['h'] = 34, ['i'] = 35, ['j'] = 36,
		['k'] = 37, ['l'] = 38, ['m'] = 39, ['n'] = 40, ['o'] = 41,
		['p'] = 42, ['q'] = 43, ['r'] = 44, ['s'] = 45, ['t'] = 46,
		['u'] = 47, ['v'] = 48, ['w'] = 49, ['x'] = 50, ['y'] = 51,
		['z'] = 52,
		['0'] = 53, ['1'] = 54, ['2'] = 55, ['3'] = 56, ['4'] = 57,
		['5'] = 58, ['6'] = 59, ['7'] = 60, ['8'] = 61, ['9'] = 62,
		['+'] = 63, ['/'] = 64
	};

	return (int)v1[c] - 1;
}

static inline char *kof_strdup_n(const char *s, uint64_t n)
{
	char *p = malloc((size_t)n + 1);
	if (p) {
		memcpy(p, s, (size_t)n);
		p[n] = 0;
	}
	return p;
}

/*
 * TEXT IN THE ENCODINGS A FILE STORES IT IN (kofcore/koftext.c).
 *
 * A Windows binary keeps its strings as UTF-16LE, so a text typed as "Kernel32" is in the file as
 * "K\0e\0r\0..." and a byte search for what was typed never finds it. The one ENCODER of a text into
 * UTF-16 code units and the one FINDER of a text in any of its encodings live here, so the viewer's Find
 * and the pattern builders (kof_dsrc_widen) ask the same code what a wide text is.
 *
 * KOF_TENC_BYTES is the text's own bytes, as typed (UTF-8, or anything: it is not validated, because a
 * byte search has always found any byte). The UTF-16 forms read the text as UTF-8 - strictly: an
 * overlong form, a surrogate, a code point past U+10FFFF or a cut sequence is refused with a reason,
 * never encoded as something else - and write each code point as one unit, or two (a surrogate pair)
 * above U+FFFF.
 *
 * THE CASE RULE is the one a byte search has: ASCII letters only. On UTF-16 it folds a UNIT whose high
 * byte is zero, never a byte on its own - folding the low byte of U+0141 would make it U+0161.
 *
 * kof_tenc_encode answers the length written, or -1 with `*why` (`out` too small included).
 * kof_tenc_find answers the first place at or after `from` where the text is in one of the encodings
 * `encs` asks for (KOF_TENC_BIT), every byte offset tried (a UTF-16 string may start at an odd one). At one
 * offset UTF-16LE is tried first, then UTF-16BE, then the bytes: the longer reading of the same place
 * is the one reported; a UTF-16BE hit that is the same bytes as the UTF-16LE text one byte on (a LE string after a
 * zero byte) is not reported, the LE one is. 1 and `hit` filled, or 0. An encoding that was asked for and could not be searched
 * (the text is not UTF-8, or longer than KOF_TENC_TEXT_MAX bytes) is a bit of `hit->skipped` with the
 * reason in `hit->why`, set whether or not something was found: a search that skipped is not "no match".
 * The work is linear in the haystack times the text; nothing is allocated.
 */
enum kof_tenc {
	KOF_TENC_BYTES = 0,
	KOF_TENC_UTF16LE,
	KOF_TENC_UTF16BE,
	KOF_TENC_N
};

#define KOF_TENC_BIT(e)    (1u << (e))
#define KOF_TENC_ALL       (KOF_TENC_BIT(KOF_TENC_N) - 1u)
/* The longest text searched as UTF-16: its units are encoded on the stack (two bytes a byte of UTF-8 at
 * most). The DoS bound of one call; a longer text is searched as bytes and the rest is reported. */
#define KOF_TENC_TEXT_MAX  512u

struct kof_tenc_find_req {
	kof_buf        hay;
	uint64_t       from;
	const uint8_t *text;
	size_t         text_n;
	uint8_t        encs;     /* KOF_TENC_BIT of each encoding to look for */
	uint8_t        icase;    /* ASCII letters compare either way */
};

struct kof_tenc_hit {
	uint64_t    at;          /* where the hit starts */
	uint32_t    len;         /* its bytes in the haystack */
	uint8_t     enc;         /* enum kof_tenc it was found in */
	uint8_t     skipped;     /* KOF_TENC_BIT of each encoding asked for and not searched */
	const char *why;         /* the reason for the first one skipped, else NULL */
};

const char *kof_tenc_name(enum kof_tenc e);
long        kof_tenc_encode(const uint8_t *in, size_t n, enum kof_tenc enc, uint8_t *out, size_t cap,
			    const char **why);
int         kof_tenc_find(const struct kof_tenc_find_req *rq, struct kof_tenc_hit *hit);

#endif /* KOFENG_KOFCORE_H */
