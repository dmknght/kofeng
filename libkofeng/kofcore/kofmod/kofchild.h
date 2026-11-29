/*
 * kofchild.h - producing a child object: declaring it, filling it, decoding
 * and decrypting into it, and saying it was not fully examined.
 *
 * Part of the module ABI; a module includes <kofmod/kofsig.h>, never this file.
 */

#ifndef KOFENG_KOFCHILD_H
#define KOFENG_KOFCHILD_H

#include <stdint.h>
#include "kofctx.h"
#include "kofentry.h"
#include "kofbroken.h"

/*
 * The request forms below are inline functions so a request is read once, whatever its fields hold.
 * ALWAYS inlined: under -Os a module would otherwise get an out-of-line copy of each, and a module's
 * pack bytes would move for nothing but the spelling of its calls (measured: upx_pe's blob grew 96 bytes).
 */
#if defined(__GNUC__) || defined(__clang__)
#define KOF_REBUILD_INLINE static inline __attribute__((always_inline))
#else
#define KOF_REBUILD_INLINE static inline
#endif

/*
 * YIELDING CHILD OBJECTS
 *
 *     kof_rebuild_window(off, len)     a range of this object, no copy
 *     kof_rebuild_write(bytes, n)             bytes that did not exist before
 *     kof_rebuild_done()                    close this child, start the next
 *
 * Every one returns zero when the engine will take no more - the budget is gone,
 * or the tree is as deep or as wide as it is allowed to get. A module must stop
 * when it sees that, and looping regardless costs nothing but achieves nothing:
 * the host has already stopped accepting.
 *
 * A decompressor therefore looks like this, and cannot be written to allocate
 * first and check afterwards:
 *
 *     while (more_input) {
 *             n = inflate_some(buf, sizeof buf);
 *             if (!kof_rebuild_write(buf, n))
 *                     return;              // budget gone; the scan says so
 *     }
 *     kof_rebuild_done();
 */
#define kof_rebuild_window(off, len)                                         \
	((ctx)->content->window ?                                          \
	 (ctx)->content->window((ctx), (uint64_t)(off), (uint64_t)(len)) : 0)

#define kof_rebuild_write(bytes, n)                                                 \
	((ctx)->content->emit ?                                            \
	 (ctx)->content->emit((ctx), (bytes), (uint32_t)(n)) : 0)

#define kof_rebuild_done()                                                        \
	((ctx)->content->child ? (ctx)->content->child((ctx)) : 0)

/*
 * Join a scattered region into the object being produced. See `gather` above.
 *
 * Does not close the child: a module gathering two regions into one object is a
 * legitimate thing to want, so where the object ends stays the module's decision.
 */
#define kof_rebuild_gather(region_mask, cap)                                   \
	((ctx)->content->gather ?                                          \
	 (ctx)->content->gather((ctx), (uint32_t)(region_mask),            \
				(uint64_t)(cap)) : 0)

/* Bounded by the host's ceiling alone. */
#define kof_rebuild_gather_all(region_mask) kof_rebuild_gather((region_mask), 0)

/*
 * WHAT THE NEXT CHILD IS - its name, kind, format and entry, in ONE statement (owner,
 * 2026-11-23: the declaration of a child has one source). Every producer says it this way: a
 * module through this macro, and the host's own producers (the entries a parse declared, the
 * objects an executable carries, the normalised view, an island) through the same engine
 * function the slot calls (oc_rebuild_id), so there is one path into the child.
 *
 *     struct kof_rebuild_id_req id = { .size = sizeof id };
 *
 *     id.name_off = e->name_off;  id.name_len = e->name_len;
 *     id.kind = KOF_ENT_CONTENT;  id.fmt = e->format;
 *     id.entry = e->index;        id.entry_set = 1;
 *     kof_rebuild_id(&id);
 *     kof_rebuild_window(e->data_off, e->size);
 *
 * Said BEFORE the bytes and spent by the next child, made or refused; a second call before the
 * close replaces the first WHOLE (a field not given is cleared, so a claim cannot outlive its
 * child). A child produced with no call has no name, kind UNKNOWN and a sniffed format.
 *
 * NOT IN IT: the child's LEVEL (enum kof_child_level). A module's level is its KOF_ANALYZE_STEP,
 * which the build requires, and the engine stamps it on the child (oc_kid_push); a field here
 * would be a second carrier. Nor what was done to the bytes: the engine records that from the
 * call that made them (KOF_XF_*, kofentry.h).
 *
 * `name_off`/`name_len` name it from a range of this object and are judged against the
 * container's own standard (a longer name is invalid: the child is opened unnamed and reads
 * damaged). `label` is a name the producer composed, read only when `name_len` is 0. `size` is
 * the struct as the module was built (the append rule); a shorter one is refused, answer 0.
 */
struct kof_rebuild_id_req {
	uint32_t size;            /* sizeof (struct kof_rebuild_id_req) */
	uint32_t kind;            /* enum kof_entry_kind; KOF_ENT_UNKNOWN: not said */
	uint32_t entry;           /* the entry of this object it is the content of, when entry_set */
	uint8_t  entry_set;       /* a flag, not a sentinel: entry 0 is a real answer */
	uint8_t  fmt;             /* enum kof_format; KOF_FMT_UNKNOWN: the bytes decide */
	uint8_t  pad_[2];
	uint64_t name_off, name_len;
	const char *label;
};

KOF_REBUILD_INLINE int kof_rebuild_id_(const struct kof_obj_ctx *ctx, const struct kof_rebuild_id_req *rq)
{
	return ctx->content->rebuild_id ? ctx->content->rebuild_id(ctx, rq) : 0;
}
/* Variadic so a compound literal's commas pass through the preprocessor: kof_rebuild_id(&(struct ...){ a, b }). */
#define kof_rebuild_id(...) kof_rebuild_id_((ctx), __VA_ARGS__)

/*
 * WHETHER THE NEXT CHILD HOLDS ALL OF WHAT IT IS OF - the child's OWN state, carried by the
 * child's object (its `broken`), not by this one.
 *
 *     struct kof_rebuild_state_req st = { .size = sizeof st, .state = KOF_REBUILD_PARTIAL, .reason = KOF_BROKEN_ENCRYPTED };
 *     kof_rebuild_state(&st);
 *     kof_rebuild_done();
 *
 * A PATCH: when this object's layer already has its child (an earlier production of the same member,
 * place or layer), `patch` says the next child's bytes are a range of THAT child rebuilt, written at `at`
 * over it - the bytes outside the range stay as they were (owner, 2026-11-23: a run that rebuilt one
 * region declares a patch of that region, it does not overwrite the object). A range past the child's end
 * grows it, up to the object cap; past that it is cut and said. With no such child yet, a patch is the
 * child itself.
 *
 * Spent by the next child like kof_rebuild_id. What a module could not produce AT ALL - an
 * entry it does not open - has no child to carry it, and stays this object's own report:
 * kof_rebuild_broken (kofeng/CLAUDE.md rule 4: when nothing is kept, the parent reports it).
 * A declared section whose bytes are still a ciphertext (KOF_SECF_CIPHERTEXT) is kept on the
 * child's object as such (its ciphertext ranges: the child reads Encrypted until a child of it decrypts them).
 */
enum kof_rebuild_state {
	KOF_REBUILD_COMPLETE = 0,
	KOF_REBUILD_PARTIAL
};

struct kof_rebuild_state_req {
	uint32_t size;            /* sizeof (struct kof_rebuild_state_req) */
	uint8_t  state;           /* enum kof_rebuild_state */
	uint8_t  reason;          /* enum kof_broken, when PARTIAL */
	uint8_t  patch;           /* 1: the next child's bytes are a PATCH of this layer's child at `at` */
	uint8_t  pad_;
	uint64_t at;              /* where in that child the patch is written, when `patch` */
};

KOF_REBUILD_INLINE int kof_rebuild_state_(const struct kof_obj_ctx *ctx, const struct kof_rebuild_state_req *rq)
{
	return ctx->content->rebuild_state ? ctx->content->rebuild_state(ctx, rq) : 0;
}
#define kof_rebuild_state(...) kof_rebuild_state_((ctx), __VA_ARGS__)

/*
 * Decode an entry's whole coding chain into a child.
 *
 *     kuncoat_decode_chain(e->index)
 *
 * For a container that has an entry table: the chain, its order and its
 * bounds are all the host's, and what the module supplies is which entry.
 */
/*
 * Would anything look inside a child of this format - ask before decoding.
 *
 *     if (!kof_fmt_wanted(KOF_FMT_FONT))
 *             continue;               // nothing targets fonts
 *
 * See fmt_wanted for why this is the module's decision and not the engine's,
 * and why a yes for KOF_FMT_UNKNOWN is not a loophole. Answers 1 when the host
 * offers no opinion, so a producer that asks is never worse off than one that
 * does not.
 */
#define kof_fmt_wanted(fmt)                                                \
	((ctx)->content->fmt_wanted ?                                      \
	 (ctx)->content->fmt_wanted((ctx), (uint8_t)(fmt)) : 1)

#define kuncoat_decode_chain(index)                                            \
	((ctx)->content->unpack_chain ?                                    \
	 (ctx)->content->unpack_chain((ctx), (uint32_t)(index)) : 0u)




/*
 * Which version of the packer this object is, as read from the binary - the
 * version text alone ("2.12-2.19 LZMA", never "PE:MPRESS 2.12-2.19 LZMA"; the
 * name is the module's KOF_TARGET_CONTENT). A module with no version calls
 * nothing.
 *
 *     b = mp_build_of(ctx, pe);
 *     if (!b)
 *             return;              -- an unknown build is not read
 *     kof_rebuild_build(b->ver);
 *
 * See `packer_build` for why this is settled before anything is unpacked.
 */
#define kof_rebuild_build(s)                                                \
	((void)((ctx)->content->packer_build ?                              \
		((ctx)->content->packer_build((ctx), (s)), 0) : 0))

/*
 * The declared image is to be written as a file of this format.
 *
 *     kof_rebuild_section(&(struct kof_rebuild_section_req){ ".text", HDR, n, ..., KOF_SECF_CODE });
 *     kof_rebuild_as(KOF_FMT_ELF, KOF_ARCH_X86, 0x08048000u);
 *     kof_rebuild_image();
 *     kof_rebuild_at(HDR);
 *
 * See `as_format` for when this is needed and when the parent answers.
 */
#define kof_rebuild_as(fmt, arch, base)                                     \
	((void)((ctx)->content->as_format ?                                 \
		((ctx)->content->as_format((ctx), (uint8_t)(fmt),           \
					   (uint8_t)(arch),                 \
					   (uint64_t)(base)), 0) : 0))

/*
 * This object is a wrapper and the child about to be closed is what was inside.
 *
 *     kof_rebuild_write(plain, n);
 *     kof_rebuild_supersedes();
 *     kof_rebuild_done();
 *
 * See `supersede` for what it does and does not stop.
 */
#define kof_rebuild_supersedes()                                            \
	((void)((ctx)->content->supersede ?                                 \
		((ctx)->content->supersede((ctx)), 0) : 0))


/*
 * Decompress a DEFLATE stream at off into the object being produced.
 *
 * `len` bounds the input, not the output: the stream ends where DEFLATE says it
 * does, which is usually sooner. Returns bytes produced - zero when nothing could
 * be decoded, which is the answer for a corrupt stream and for a budget that was
 * already gone.
 *
 * It does not close the child. A module may want to put more after the
 * decompressed bytes, or decompress two streams into one object, so kof_rebuild_done()
 * stays the module's to call:
 *
 *     kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = gz->data_off, .len = gz->data_len });
 *     kof_rebuild_done();
 */
struct kuncoat_decompress_req {
	uint32_t method;          /* enum kuncoat_method */
	uint32_t index;           /* kuncoat_decompress_entry: the entry's own index */
	uint64_t off, len;        /* the coded range of this object; `len` bounds the input */
	uint64_t out_hint;        /* the size the container states, 0 when it states none */
	void    *buf;             /* kuncoat_decompress_peek: the module's buffer, `cap` bytes */
	uint32_t cap;
};

KOF_REBUILD_INLINE uint64_t kuncoat_decompress_(const struct kof_obj_ctx *ctx, const struct kuncoat_decompress_req *rq)
{
	return ctx->content->unpack ? ctx->content->unpack(ctx, rq->method, rq->off, rq->len, rq->out_hint) : 0;
}
#define kuncoat_decompress(...) kuncoat_decompress_((ctx), __VA_ARGS__)


/* kof_rebuild_read(off, buf, cap) / kof_rebuild_poke(off, buf, n) - see
 * produced_read and produced_poke above. */
#define kof_rebuild_read(off, buf, cap)                                        \
	((ctx)->content->produced_read                                     \
	 ? (ctx)->content->produced_read((ctx), (uint64_t)(off), (buf),    \
					 (uint32_t)(cap)) : 0u)

/*
 * Start this child as a copy of the object being unpacked, then change it with
 * kof_rebuild_poke. See `derive` in struct kof_content.
 */
/*
 * WHAT A SECTION IS, BEYOND WHERE IT IS.
 *
 * Three axes, and they are independent: what the bytes are for, where they came
 * from, and whether they can be read yet.
 */
/*
 * WHAT A DECLARED SECTION MAY BE READ, WRITTEN OR RUN AS.
 *
 * Here and not in kofmod/pe.h because a declaration is not about PE: a module
 * that targets several formats, or none, still has to say what a range it
 * recovered is for - and including a format header would tie it to that one
 * format, which the build refuses for a good reason (kof_<fmt>() casts
 * ctx->file_header and there is no single view when there are several targets).
 *
 * Same bits as KOF_PE_PERM_*, which is what the PE parser already reports.
 */
/*
 * HOW MUCH ROOM THE ENGINE NEEDS IN FRONT OF THE CONTENT when it is asked to
 * write an ELF header - see kof_rebuild_as and kof_elf_write_hdr.
 *
 * The ELF header plus one program header, which is what that writer emits: one
 * PT_LOAD over the whole file. A module declaring its first section at this
 * address leaves exactly the room and no padding; declaring it further out is
 * allowed and the gap is padding; declaring it closer is refused, because a
 * header that does not fit in front of the content would have to overwrite it.
 *
 * Published rather than inferred because a module has to place its sections
 * BEFORE the engine writes anything, so it cannot ask afterwards how much was
 * used.
 */
#define KOF_REBUILD_HDR_ELF32       0x54u
#define KOF_REBUILD_HDR_ELF64       0x78u

#define KOF_REBUILD_PERM_X          0x0001u
#define KOF_REBUILD_PERM_W          0x0002u
#define KOF_REBUILD_PERM_R          0x0004u

/* KOF_SECF_*: the section flags a declaration carries - defined by libgenome
 * (<genotype/image/section_flags.h>), included at the top of this file. */

#define kof_rebuild_at(off)                                                    \
	((ctx)->content->at ? (ctx)->content->at((ctx), (uint64_t)(off)) : 0)

#define kof_rebuild_image()                                                    \
	((ctx)->content->image ? (ctx)->content->image((ctx)) : 0)

struct kof_rebuild_section_req {
	const char *name;
	uint64_t    rva, vsz;     /* where in the image and how long, in memory */
	uint32_t    perm;         /* KOF_REBUILD_PERM_* */
	uint32_t    flags;        /* KOF_SECF_* */
};

KOF_REBUILD_INLINE int kof_rebuild_section_(const struct kof_obj_ctx *ctx, const struct kof_rebuild_section_req *rq)
{
	return ctx->content->section ? ctx->content->section(ctx, rq->name, rq->rva, rq->vsz, rq->perm, rq->flags) : -1;
}
#define kof_rebuild_section(...) kof_rebuild_section_((ctx), __VA_ARGS__)

#define kof_rebuild_reset()                                           \
	((ctx)->content->sections_reset                                    \
	 ? (ctx)->content->sections_reset((ctx)) : 0)

/*
 * WHAT THE CHILD IMPORTS - see `import` in struct kof_content.
 *
 *     for (each entry the container lists)
 *             kof_rebuild_import(&(struct kof_rebuild_import_req){ dll, fn, 0, slot_rva });
 *     need = kof_rebuild_import_bytes();
 *     kof_rebuild_section(&(struct kof_rebuild_section_req){ ".kofimp", at, need, KOF_REBUILD_PERM_R,
 *                           KOF_SECF_DATA | KOF_SECF_SYNTHETIC);
 *     kof_rebuild_import_at(at);
 *
 * By ordinal: pass NULL for `fn` and the number for `ordinal`.
 */
struct kof_rebuild_import_req {
	const char *dll, *fn;     /* fn NULL: by ordinal */
	uint32_t    ordinal;
	uint64_t    iat_rva;      /* the slot the loader writes the address to */
};

KOF_REBUILD_INLINE int kof_rebuild_import_(const struct kof_obj_ctx *ctx, const struct kof_rebuild_import_req *rq)
{
	return ctx->content->import ? ctx->content->import(ctx, rq->dll, rq->fn, rq->ordinal, rq->iat_rva) : 0;
}
#define kof_rebuild_import(...) kof_rebuild_import_((ctx), __VA_ARGS__)

#define kof_rebuild_import_bytes()                                        \
	((ctx)->content->import_bytes                                      \
	 ? (ctx)->content->import_bytes((ctx)) : (uint64_t)0)

#define kof_rebuild_import_at(rva)                                        \
	((ctx)->content->import_at                                         \
	 ? (ctx)->content->import_at((ctx), (uint64_t)(rva)) : 0)

#define kof_rebuild_opened()                                           \
	((ctx)->content->opened_already                                    \
	 ? (ctx)->content->opened_already((ctx)) : 0)

/*
 * Recover and report the APIs a PE resolves for itself - see `api_resolved`
 * and `sym_import` in struct kof_content.
 *
 *     for (i = 0; kof_syms_api_resolved(i, dll, sizeof dll, fn, sizeof fn); i++)
 *             kof_syms_import(dll, fn);
 */
#define kof_syms_api_resolved(i, dll, dll_cap, fn, fn_cap)                     \
	((ctx)->content->api_resolved                                      \
	 ? (ctx)->content->api_resolved((ctx), (uint32_t)(i), (dll),       \
					(uint32_t)(dll_cap), (fn),         \
					(uint32_t)(fn_cap)) : 0u)

#define kof_syms_import(dll, fn)                                           \
	((ctx)->content->sym_import                                        \
	 ? (ctx)->content->sym_import((ctx), (dll), (fn)) : 0u)

/*
 * What a range of this object holds once decrypted, for its normalised view - see `norm_patch` in
 * struct kof_content. Ranges in increasing order of offset, none overlapping; 1 taken, 0 refused.
 *
 *     kof_norm_patch(text_off, 2u * units, plain_utf16le, 2u * chars);
 */
#define kof_norm_patch(off, len, bytes, n)                                \
	((ctx)->content->norm_patch                                        \
	 ? (ctx)->content->norm_patch((ctx), (uint64_t)(off), (uint64_t)(len), \
				      (bytes), (uint32_t)(n)) : 0)

#define kof_rebuild_layout_of_image()                                       \
	((ctx)->content->layout_of_produced                                \
	 ? (ctx)->content->layout_of_produced((ctx)) : (uint64_t)0)

#define kof_rebuild_dir(idx, rva, size)                                        \
	((ctx)->content->child_dir                                         \
	 ? (ctx)->content->child_dir((ctx), (uint32_t)(idx),               \
				     (uint64_t)(rva), (uint64_t)(size)) : 0)

#define kof_rebuild_entry_point(rva)                                             \
	((ctx)->content->child_entry_rva                                   \
	 ? (ctx)->content->child_entry_rva((ctx), (uint64_t)(rva)) : 0)

#define kof_rebuild_derive()                                                   \
	((ctx)->content->derive ? (ctx)->content->derive((ctx)) : 0)

#define kof_rebuild_poke(off, buf, n)                                          \
	((ctx)->content->produced_poke                                     \
	 ? (ctx)->content->produced_poke((ctx), (uint64_t)(off), (buf),    \
					 (uint32_t)(n)) : 0)


/*
 * Decrypt a range of this object and produce what comes out:
 *
 *     struct kof_capsid c = { KOF_CAPSID_XOR_KEY, 0, key, key_len };
 *     kuncoat_decrypt(&(struct kuncoat_decrypt_req){ .cipher = &c, .off = ct_off, .len = ct_len });
 *
 * The bytes are the result of the cipher over the range as it sits in the object,
 * in order, taken by the host in as many pieces as its budget allows - a module
 * does not chunk. Returns how many were produced; zero is a refusal or a
 * descriptor that names no cipher. See kofmod/kofdecode.h.
 */
struct kuncoat_decrypt_req {
	const struct kof_capsid *cipher;
	uint64_t off, len;        /* kuncoat_decrypt, _peek: the range of this object */
	const void *in;           /* kuncoat_decrypt_apply: the module's own bytes, `n` of them */
	uint32_t n;
	void    *buf;             /* _peek, _apply: the module's buffer, `cap` bytes */
	uint32_t cap;
};

KOF_REBUILD_INLINE uint64_t kuncoat_decrypt_(const struct kof_obj_ctx *ctx, const struct kuncoat_decrypt_req *rq)
{
	return ctx->content->decrypt ? ctx->content->decrypt(ctx, rq->cipher, rq->off, rq->len) : 0u;
}
#define kuncoat_decrypt(...) kuncoat_decrypt_((ctx), __VA_ARGS__)

/*
 * Run a cipher over the module's own bytes - the keystream of RC4 is what it
 * returns when `in` is zeros - into the module's own buffer:
 *
 *     n = kuncoat_decrypt_apply(&(struct kuncoat_decrypt_req){ .cipher = &c, .in = zeros, .n = 9, .buf = ks, .cap = sizeof ks });
 *
 * Available to a detector as well as an unpacker. Returns the bytes written.
 */
KOF_REBUILD_INLINE uint32_t kuncoat_decrypt_apply_(const struct kof_obj_ctx *ctx, const struct kuncoat_decrypt_req *rq)
{
	return ctx->content->capsid_apply ? ctx->content->capsid_apply(rq->cipher, rq->in, rq->n, rq->buf, rq->cap) : 0u;
}
#define kuncoat_decrypt_apply(...) kuncoat_decrypt_apply_((ctx), __VA_ARGS__)

/*
 * The same, into the module's own buffer and producing nothing:
 *
 *     n = kuncoat_decrypt_peek(&(struct kuncoat_decrypt_req){ .cipher = &c, .off = off, .len = len, .buf = buf, .cap = sizeof buf });
 *
 * Returns the bytes written, at most `cap`.
 */
KOF_REBUILD_INLINE uint32_t kuncoat_decrypt_peek_(const struct kof_obj_ctx *ctx, const struct kuncoat_decrypt_req *rq)
{
	return ctx->content->decrypt_peek ? ctx->content->decrypt_peek(ctx, rq->cipher, rq->off, rq->len, rq->buf, rq->cap) : 0u;
}
#define kuncoat_decrypt_peek(...) kuncoat_decrypt_peek_((ctx), __VA_ARGS__)

/*
 * Decode the front of a stream into `buf`, for a header that is compressed.
 *
 *     uint8_t hdr[512];
 *     n = kuncoat_decompress_peek(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_NRV2E_8, .off = off, .len = len, .buf = hdr, .cap = sizeof hdr });
 *
 * Reads; produces nothing. See `unpack_peek` above for why it exists.
 */
KOF_REBUILD_INLINE uint32_t kuncoat_decompress_peek_(const struct kof_obj_ctx *ctx, const struct kuncoat_decompress_req *rq)
{
	return ctx->content->unpack_peek ? ctx->content->unpack_peek(ctx, rq->method, rq->off, rq->len, rq->buf, rq->cap) : 0u;
}
#define kuncoat_decompress_peek(...) kuncoat_decompress_peek_((ctx), __VA_ARGS__)

/* DEFLATE streams, so it needs no size: spelled out because a gzip or zip module
 * has nothing sensible to pass and should not have to invent one. */

/* The same, for a stream that carries zlib framing - or might. The host checks
 * the header and falls back to raw DEFLATE when there is none, so a caller that
 * cannot tell the two apart names this one. Needs no size either. */

/*
 * Decode entry `index` of this object into the object being produced.
 *
 * For an entry whose bytes are scattered - a compound file stream is a chain, not
 * a range - which is why this takes an index and not an offset. See `unpack_entry`.
 *
 *     kof_rebuild_id(&id);              (the entry's name, see kof_rebuild_id)
 *     if (kuncoat_decompress_entry(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_OVBA, .index = i }))
 *             kof_rebuild_done();
 */
KOF_REBUILD_INLINE uint64_t kuncoat_decompress_entry_(const struct kof_obj_ctx *ctx, const struct kuncoat_decompress_req *rq)
{
	return ctx->content->unpack_entry ? ctx->content->unpack_entry(ctx, rq->method, rq->index, rq->out_hint) : 0;
}
#define kuncoat_decompress_entry(...) kuncoat_decompress_entry_((ctx), __VA_ARGS__)

/*
 * Report that this object was not fully examined.
 *
 * For the case only the module knows about: a container it could open in part, a
 * compression method it does not implement, a structure that stopped making sense
 * part way through. Anything the host can see - budgets, ceilings, a corrupt
 * stream - it already records on its own.
 *
 * What it changes is the verdict: the object is reported as not fully examined
 * instead of as clean, with the reason given. Whether it also returns is the
 * caller's choice and is spelled by which of the two forms below is used.
 *
 *     KOF_REBUILD_BROKEN(KOF_BROKEN_UNSUPPORTED);   - records and returns
 *     kof_rebuild_broken(KOF_BROKEN_DAMAGED);       - records and carries on
 */
/*
 * Reasons a module can give: enum kof_broken (<kofmod/kofbroken.h>), the set the host
 * uses on its own account, so a caller sees one vocabulary whoever noticed the problem.
 */

/*
 * Two forms, and the case is what tells them apart.
 *
 * KOF_REBUILD_BROKEN records the reason and RETURNS, which is what nearly every site
 * wants: the module has found out it cannot go on, and the `return` underneath was
 * a line that only ever said so again. Upper case because it changes control flow -
 * the same rule the other macros that end a function follow, and the reason a
 * reader can tell which ones do without looking any of them up.
 *
 * kof_rebuild_broken records and carries on, for the module that has recovered
 * something and means to keep it. That is now the commoner of the two - 37 call
 * sites against 18 - and every one of them is in a module that walks entries,
 * exactly as this note predicted when there were none: an entry in a zip whose
 * compression method this build lacks is a reason to record and move to the NEXT
 * entry, not to abandon the entries already recovered.
 */
#define kof_rebuild_broken(reason)                                             \
	((void)((ctx)->content->incomplete ?                               \
		((ctx)->content->incomplete((ctx), (uint32_t)(reason)), 0) : 0))

#define KOF_REBUILD_BROKEN(reason)                                             \
	do {                                                               \
		kof_rebuild_broken(reason);                                    \
		return;                                                    \
	} while (0)

#endif /* KOFENG_KOFCHILD_H */
