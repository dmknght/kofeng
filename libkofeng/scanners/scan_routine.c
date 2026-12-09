/*
 * scan_routine.c - the one place a format picks its scan routine (scan_routine.h).
 */
#include "scan_routine.h"
#include "scan_int.h"

const struct kof_scan_routine *sx_routine_of(uint8_t format)
{
	switch (format) {
	case KOF_FMT_PE:
		return &sx_routine_pe;
	case KOF_FMT_ELF:
		return &sx_routine_elf;
	default:
		return NULL;
	}
}
