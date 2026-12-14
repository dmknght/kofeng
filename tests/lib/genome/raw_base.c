/*
 * raw_base - the address map of a payload with no format: identity when no base was declared, [base, base+size) when one was.
 * RAWDUMP-ADDR-IDENTITY: `mov edi, 0x401040` in a dump taken at 0x401000 must reach the byte at offset 0x40, not fall past the buffer.
 */
#include <stdio.h>
#include <stdint.h>

#include <genotype/image/obj.h>
#include <genotype/image/image_addr.h>

static int fails;
#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

int main(void)
{
	struct kgenome_vseg one[] = { { 0, 0x100, 0x401000 } };
	struct kgenome_vseg two[] = { { 0, 0x100, 0x7fff0000 }, { 0x100, 0x80, 0x1000 } };   /* far apart in the guest, adjacent in the dump */
	struct kgenome_vseg top[] = { { 0, 0x80, UINT64_MAX - 0x7f } };
	struct kgenome_obj o = { .format = KGENOME_FMT_NONE, .obj_size = 0x180 };
	struct kgenome_image_seg g;

	/* no table: the identity, as before */
	CK(kgenome_image_addr_to_off(&o, 0x40) == 0x40);
	CK(kgenome_image_off_to_addr(&o, 0x40) == 0x40);
	CK(kgenome_image_seg_at(&o, 0x1000, &g) == 1 && g.delta == 0);

	/* one run: addresses are base + offset, and only inside it */
	o.vseg = one; o.n_vseg = 1;
	CK(kgenome_image_addr_to_off(&o, 0x401040) == 0x40);
	CK(kgenome_image_addr_to_off(&o, 0x4010ff) == 0xff);
	CK(kgenome_image_addr_to_off(&o, 0x401100) == KGENOME_BROKEN);   /* one past the end */
	CK(kgenome_image_addr_to_off(&o, 0x400fff) == KGENOME_BROKEN);   /* one before the base */
	CK(kgenome_image_addr_to_off(&o, 0x40) == KGENOME_BROKEN);       /* an offset is no address here */
	CK(kgenome_image_off_to_addr(&o, 0x40) == 0x401040);
	CK(kgenome_image_off_to_addr(&o, 0x100) == KGENOME_BROKEN);
	CK(kgenome_image_seg_at(&o, 0x10, &g) == 1 && g.lo == 0 && g.hi == 0x100 && g.delta == 0x401000);

	/* two runs far apart in the guest: the second is NOT reached from the first, and each resolves on its own */
	o.vseg = two; o.n_vseg = 2;
	CK(kgenome_image_addr_to_off(&o, 0x7fff0010) == 0x10);
	CK(kgenome_image_addr_to_off(&o, 0x1010) == 0x110);
	CK(kgenome_image_addr_to_off(&o, 0x7fff0100) == KGENOME_BROKEN);   /* off the end of run 0: NOT the start of run 1 */
	CK(kgenome_image_off_to_addr(&o, 0x110) == 0x1010);
	CK(kgenome_image_off_to_addr(&o, 0x17f) == 0x107f);
	CK(kgenome_image_off_to_addr(&o, 0x180) == KGENOME_BROKEN);

	/* a run at the top of the space */
	o.vseg = top; o.n_vseg = 1;
	CK(kgenome_image_addr_to_off(&o, UINT64_MAX) == 0x7f);
	CK(kgenome_image_addr_to_off(&o, 0) == KGENOME_BROKEN);

	printf("raw_base: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
