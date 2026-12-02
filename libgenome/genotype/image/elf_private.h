/*
 * elf_private.h - the ELF constants the parse (elf_image.c) and the table walks (elf_walk.c) share. Private to the lib (CLAUDE.md 12): the public
 * names are in elf_types.h and elf_image.h.
 */
#ifndef KGENOME_ELF_PRIVATE_H
#define KGENOME_ELF_PRIVATE_H

/* e_ident indices */
#define KGENOME_ELFRAW_EI_MAG0		0
#define KGENOME_ELFRAW_EI_CLASS	4
#define KGENOME_ELFRAW_EI_DATA		5
#define KGENOME_ELFRAW_EI_VERSION	6
#define KGENOME_ELFRAW_EI_OSABI	7
#define KGENOME_ELFRAW_EI_ABIVERSION	8

#define KGENOME_ELFRAW_ELFCLASS32	1
#define KGENOME_ELFRAW_ELFCLASS64	2
#define KGENOME_ELFRAW_ELFDATA2LSB	1
#define KGENOME_ELFRAW_ELFDATA2MSB	2
#define KGENOME_ELFRAW_EV_CURRENT	1

/* Header sizes per class. */
#define KGENOME_ELFRAW_EHDR32_SIZE	52
#define KGENOME_ELFRAW_EHDR64_SIZE	64
#define KGENOME_ELFRAW_PHDR32_SIZE	32
#define KGENOME_ELFRAW_PHDR64_SIZE	56
#define KGENOME_ELFRAW_SHDR32_SIZE	40
#define KGENOME_ELFRAW_SHDR64_SIZE	64

/* e_machine values worth normalising. Anything else becomes KGENOME_ARCH_OTHER. */
#define KGENOME_ELFRAW_EM_386		3
#define KGENOME_ELFRAW_EM_MIPS		8
#define KGENOME_ELFRAW_EM_PPC		20
#define KGENOME_ELFRAW_EM_PPC64	21
#define KGENOME_ELFRAW_EM_ARM		40
#define KGENOME_ELFRAW_EM_ARC_COMPACT	93
#define KGENOME_ELFRAW_EM_ARC_COMPACT2	195
#define KGENOME_ELFRAW_EM_ARC		45
#define KGENOME_ELFRAW_EM_SPARC	2
#define KGENOME_ELFRAW_EM_68K		4
#define KGENOME_ELFRAW_EM_SPARC32PLUS	18
#define KGENOME_ELFRAW_EM_SH		42
#define KGENOME_ELFRAW_EM_SPARCV9	43
#define KGENOME_ELFRAW_EM_OPENRISC	92
#define KGENOME_ELFRAW_EM_XTENSA	94
#define KGENOME_ELFRAW_EM_CRIS		76      /* ELF gABI and glibc: 113 is Altera Nios II, which this called CRIS (image_elf_attack Q1) */
#define KGENOME_ELFRAW_EM_MICROBLAZE	189
#define KGENOME_ELFRAW_EM_X86_64	62
#define KGENOME_ELFRAW_EM_AARCH64	183
#define KGENOME_ELFRAW_EM_RISCV	243

/*
 * e_phnum == KGENOME_ELFRAW_PN_XNUM means the real count lives in the section table. Not
 * handled yet; flagged so the gap shows up in a corpus rather than silently.
 */
#define KGENOME_ELFRAW_PN_XNUM		0xffff

#endif /* KGENOME_ELF_PRIVATE_H */
