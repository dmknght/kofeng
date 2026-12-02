/*
 * elf_symbol_index - SYM-IDX-1: a symbol index past the table's declared count is not a symbol.
 *
 * kgenome_elf_symbol_at(file, table, i) read the record at table + i * recsize whenever the bytes were in the file: a
 * relocation whose r_sym is past the symbol table (hostile, or a table cut short by sh_size) read the bytes that FOLLOW
 * the table as a symbol, and diag_sym.c's note_symref could put that fabricated name on real evidence.
 *
 * RED on base (measured): index 2 of a 2-record table followed by data reads as a symbol (returns 1).
 * GREEN after: every index >= n_decl is refused (0), both classes; every index < n reads.
 *
 * WHY THE OLD TESTS MISSED IT: (b) hostile_image.c probes n_decl + 1000 only when that record lies inside the buffer,
 * which no fixture's table had; no test asked the first index past the table with data after it.
 */
#include <stdio.h>
#include <string.h>
#include <genotype/image/elf_image.h>

static int failures;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

int main(void)
{
	uint8_t buf[512];
	struct kgenome_elf_symtab t;
	struct kgenome_elf_symbol s;
	unsigned elf64, i;

	for (i = 0; i < sizeof buf; i++)
		buf[i] = (uint8_t)(0x41u + i % 23u);      /* the bytes after the table: data, not records */
	for (elf64 = 0; elf64 < 2; elf64++) {
		memset(&t, 0, sizeof t);
		t.off = 16;
		t.recsize = elf64 ? 24u : 16u;
		t.n = t.n_decl = 2;
		t.elf64 = (uint8_t)elf64;
		for (i = 0; i < 2; i++)
			CK(kgenome_elf_symbol_at(kof_buf_make(buf, sizeof buf), &t, i, &s) == 1, "elf64=%u: record %u of the table refused", elf64, i);
		for (i = 2; i < 6; i++)
			CK(kgenome_elf_symbol_at(kof_buf_make(buf, sizeof buf), &t, i, &s) == 0,
			   "SYM-IDX-1 elf64=%u: index %u past the declared table (n_decl 2) read as a symbol", elf64, i);
		/* a table sh_size claims longer than the file holds: an index the file still holds past n is no record either */
		t.n = 1;
		CK(kgenome_elf_symbol_at(kof_buf_make(buf, sizeof buf), &t, 1, &s) == 0,
		   "elf64=%u: index past the records the file holds (n 1) read as a symbol", elf64);
	}
	if (failures) {
		printf("elf symbol index: %d failure(s)\n", failures);
		return 1;
	}
	printf("elf symbol index: ok\n");
	return 0;
}
