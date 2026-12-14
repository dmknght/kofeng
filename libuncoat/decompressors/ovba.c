/*
 * ovba.c - MS-OVBA 2.4.1 decompression.
 *
 * A container is a signature byte followed by chunks. A chunk is a two byte header
 * and then either 4096 raw bytes or a sequence of tokens; a token sequence is a flag
 * byte whose eight bits say, for the eight tokens after it, whether each is one
 * literal byte or a two byte back reference.
 *
 * The whole of the difficulty is in the back reference, and it is that the SPLIT
 * between its offset field and its length field MOVES: it depends on how many bytes
 * the current chunk has produced so far. Early in a chunk few bits are needed to
 * name an offset, so more are left for the length; later the split shifts the other
 * way. A decoder that used a fixed split would decode the first tokens of every
 * chunk correctly and then drift, which is the failure worth knowing about because
 * the output stays plausible while being wrong.
 */

#include <string.h>
#include <kofcore.h>   /* kof_ld_le16 */
#include "ovba.h"

/* ---- the chunk header --------------------------------------------------------- */

/*
 * Bits 0..11 hold the chunk's total size less three, bits 12..14 a fixed signature,
 * bit 15 whether the chunk is compressed at all.
 */
#define HDR_SIZE_MASK  0x0fffu
#define HDR_SIG_SHIFT  12u
#define HDR_SIG_MASK   0x07u
#define HDR_SIG_VALUE  0x03u          /* 0b011 */
#define HDR_COMPRESSED 0x8000u

/*
 * How many bits of a CopyToken name the offset.
 *
 * The specification writes it as ceil(log2(difference)), floored at four. This is
 * that, counted rather than computed: the position of the highest set bit of
 * difference-1, which is the same number for every value the field can hold.
 */
static uint32_t offset_bits(uint32_t difference)
{
	uint32_t bits = 4u, span = 16u;

	while (span < difference && bits < 12u) {
		bits++;
		span <<= 1;
	}
	return bits;
}

/* ---- the sink ----------------------------------------------------------------- */

/*
 * A chunk's output, held until the chunk ends.
 *
 * It has to be held rather than passed straight through, because a back reference
 * reads what this chunk already produced. 4096 bytes is the whole window - see the
 * header for why nothing reaches further.
 */
struct out {
	uint8_t buf[KUNCOAT_OVBA_CHUNK];
	uint32_t n;
};

static int flush(struct out *o, kuncoat_ovba_sink sink, void *user, uint64_t *produced)
{
	int cont = 1;

	if (o->n) {
		*produced += o->n;
		cont = sink(user, o->buf, o->n);
	}
	o->n = 0;
	return cont;
}

/* The chunks of a container from byte `at`: what OVBA and LZNT1 share. */
static enum kuncoat_status chunks_decode(const uint8_t *in, uint64_t in_len, uint64_t at, kuncoat_ovba_sink sink,
		    void *user, uint64_t *produced)
{
	struct out o;
	int st = KUNCOAT_OK;

	while (at + 2u <= in_len) {
		uint16_t hdr = kof_ld_le16(in + at);
		uint64_t end, q;
		uint32_t total = (uint32_t)(hdr & HDR_SIZE_MASK) + 3u;

		if (((hdr >> HDR_SIG_SHIFT) & HDR_SIG_MASK) != HDR_SIG_VALUE)
			return KUNCOAT_CORRUPT;

		end = at + total;
		if (end > in_len) {
			/* The last chunk claims more than the container holds.
			 * Decode what is there and say the input ran out. */
			end = in_len;
			st = KUNCOAT_TRUNCATED;
		}
		q = at + 2u;
		o.n = 0;

		if (!(hdr & HDR_COMPRESSED)) {
			/*
			 * A raw chunk is exactly 4096 bytes by the specification.
			 * What is honoured here is the chunk's own declared extent,
			 * because that is what says where the NEXT chunk begins - a
			 * file that disagrees with itself gets its own answer used
			 * consistently rather than a mixture of the two.
			 */
			/*
			 * A straight copy, so it is one - the loop it replaces
			 * moved 4096 bytes one at a time.
			 *
			 * `end > q` and not a bare subtraction. The loop
			 * tested `q < end` every round, so it copied nothing
			 * when the chunk header was the last thing in the
			 * input; written as `end - q` that case underflows a
			 * uint64 and asks memcpy for 4096 bytes from past the
			 * end. Same answer as the loop in every case, which is
			 * the only thing that makes this a replacement.
			 */
			uint64_t left = end > q ? end - q : 0;
			uint32_t k = left < KUNCOAT_OVBA_CHUNK
				   ? (uint32_t)left : KUNCOAT_OVBA_CHUNK;

			memcpy(o.buf, in + q, k);
			q += k;
			o.n = k;
			if (!flush(&o, sink, user, produced))
				return KUNCOAT_STOPPED;
			if (st == KUNCOAT_TRUNCATED)
				return st;
			at = end;
			continue;
		}

		while (q < end) {
			uint32_t flags = in[q++];
			uint32_t i;

			for (i = 0; i < 8u; i++) {
				uint32_t bits, length, offset;
				uint16_t token;
				uint32_t src;

				if (q >= end)
					break;

				if (!((flags >> i) & 1u)) {
					if (o.n >= KUNCOAT_OVBA_CHUNK) {
						/* More literals than a chunk can
						 * hold: the header lied about the
						 * size, and continuing would write
						 * past the window. */
						st = KUNCOAT_CORRUPT;
						goto done;
					}
					o.buf[o.n++] = in[q++];
					continue;
				}

				if (q + 2u > end) {
					st = KUNCOAT_TRUNCATED;
					goto done;
				}
				token = kof_ld_le16(in + q);
				q += 2u;

				/*
				 * A copy at the very start of a chunk has nothing
				 * to copy from. Well formed input never writes
				 * one; refusing it here is what keeps the offset
				 * check below working on a positive quantity.
				 */
				if (o.n == 0) {
					st = KUNCOAT_CORRUPT;
					goto done;
				}

				bits = offset_bits(o.n);
				length = (uint32_t)(token & (0xffffu >> bits)) + 3u;
				offset = (uint32_t)((token & (uint16_t)~(0xffffu >> bits))
						    >> (16u - bits)) + 1u;

				/*
				 * The field is wide enough to name an offset up
				 * to twice what the chunk has produced, so this
				 * is where a hostile container tries to read the
				 * window left over from the chunk before it.
				 */
				if (offset > o.n) {
					st = KUNCOAT_CORRUPT;
					goto done;
				}
				if (o.n + length > KUNCOAT_OVBA_CHUNK) {
					st = KUNCOAT_CORRUPT;
					goto done;
				}

				/*
				 * Byte at a time, and not a block move: the
				 * ranges are allowed to overlap, and an overlap
				 * is how the coding expresses a run.
				 */
				src = o.n - offset;
				while (length--)
					o.buf[o.n++] = o.buf[src++];
			}
		}
done:
		if (!flush(&o, sink, user, produced))
			return KUNCOAT_STOPPED;
		if (st != KUNCOAT_OK)
			return st;
		at = end;
	}

	/* One byte left over is half a chunk header: the container ended inside it. */
	if (at < in_len)
		st = KUNCOAT_TRUNCATED;
	return st;
}

enum kuncoat_status kuncoat_ovba_decode(const uint8_t *in, uint64_t in_len, kuncoat_ovba_sink sink,
		    void *user, uint64_t *produced)
{
	uint64_t pd;

	if (!produced)
		produced = &pd;
	*produced = 0;
	if (!sink || (!in && in_len))
		return KUNCOAT_BAD_ARG;
	if (!in || in_len < 1u || in[0] != KUNCOAT_OVBA_SIGNATURE)
		return KUNCOAT_CORRUPT;
	return chunks_decode(in, in_len, 1u, sink, user, produced);
}

/* LZNT1 (RtlDecompressBuffer format 2) is the same chunks with no signature byte in front. */
enum kuncoat_status kuncoat_lznt1_decode(const uint8_t *in, uint64_t in_len, kuncoat_ovba_sink sink,
		    void *user, uint64_t *produced)
{
	uint64_t pd;

	if (!produced)
		produced = &pd;
	*produced = 0;
	if (!sink || (!in && in_len))
		return KUNCOAT_BAD_ARG;
	return chunks_decode(in, in_len, 0u, sink, user, produced);
}

int kuncoat_ovba_plausible(const uint8_t *in, uint64_t in_len)
{
	uint16_t hdr;

	if (!in || in_len < 3u || in[0] != KUNCOAT_OVBA_SIGNATURE)
		return 0;
	hdr = kof_ld_le16(in + 1);
	return ((hdr >> HDR_SIG_SHIFT) & HDR_SIG_MASK) == HDR_SIG_VALUE;
}
