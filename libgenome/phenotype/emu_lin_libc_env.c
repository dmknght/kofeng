/*
 * emu_lin_libc_env.c - what the libc models answer about the process's surroundings: the calendar and the user.
 *
 * WHY. localtime_r (10 of 255 runs, owner 2026-12-16) and getpwuid_r were unmodelled: the program got 0 for a pointer it then
 * read through. Both answers are a struct glibc lays out, filled here once for both widths; the model table
 * (emu_lin_libc_model.c) decides which function reaches them.
 *
 * THE CALENDAR is UTC: the guest has no TZ and no /etc/localtime here, and glibc then answers localtime as gmtime. struct tm is
 * nine ints, then tm_gmtoff (a long) and tm_zone (a pointer): 56 bytes on amd64, 44 on i386. The date is the proleptic
 * Gregorian breakdown of the seconds (days from the epoch, then the civil date: the algorithm of H. Hinnant's days_from_civil
 * read backwards), exact for every 64-bit time a guest can pass.
 *
 * THE USER is the one the emulator is everywhere else: uid and gid 1000, name "user" (getlogin answers it), home /home/user,
 * shell /bin/sh. struct passwd is name, passwd, uid, gid, gecos, dir, shell: 48 bytes on amd64, 28 on i386; the strings go into
 * the caller's buffer, as getpwuid_r writes them, and ERANGE when they do not fit.
 */
#include <string.h>

#include "emu_lin_private.h"

int kgenome_emu_lin_tm(struct kgenome_emu *e, int64_t t, uint64_t out, uint64_t zone)
{
	const unsigned w = e->bits == 64 ? 8u : 4u;
	int64_t days = t / 86400, rem = t % 86400, era, y, m, d;
	uint64_t doe, yoe, doy, mp;
	int32_t tm[9];
	uint8_t blk[56];
	unsigned at;

	if (rem < 0) {
		rem += 86400;
		days--;
	}
	tm[0] = (int32_t)(rem % 60);                    /* tm_sec */
	tm[1] = (int32_t)(rem / 60 % 60);               /* tm_min */
	tm[2] = (int32_t)(rem / 3600);                  /* tm_hour */
	tm[6] = (int32_t)(((days % 7) + 11) % 7);        /* tm_wday: 1970-01-01 was a Thursday (4) */
	days += 719468;                                  /* from 0000-03-01 */
	era = (days >= 0 ? days : days - 146096) / 146097;
	doe = (uint64_t)(days - era * 146097);
	yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	y = (int64_t)yoe + era * 400;
	doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	mp = (5 * doy + 2) / 153;
	d = (int64_t)(doy - (153 * mp + 2) / 5 + 1);
	m = mp < 10 ? (int64_t)mp + 3 : (int64_t)mp - 9;
	y += m <= 2;
	tm[3] = (int32_t)d;                             /* tm_mday */
	tm[4] = (int32_t)(m - 1);                       /* tm_mon */
	tm[5] = (int32_t)(y - 1900);                    /* tm_year */
	{
		static const int16_t before[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
		const int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;

		tm[7] = before[m - 1] + (int32_t)d - 1 + (leap && m > 2);   /* tm_yday */
	}
	tm[8] = 0;                                      /* tm_isdst */
	memset(blk, 0, sizeof blk);
	memcpy(blk, tm, sizeof tm);
	at = w == 8u ? 40u : 36u;                       /* tm_gmtoff (0), then tm_zone */
	memcpy(blk + at + w, &zone, w);
	return kgenome_emu_mem_wr(e, out, blk, at + 2u * w) != 0;
}

int kgenome_emu_lin_passwd(struct kgenome_emu *e, uint64_t pwd, uint64_t buf, uint64_t len)
{
	static const char str[] = "user\0x\0\0/home/user\0/bin/sh";
	static const unsigned off[5] = { 0, 5, 7, 8, 19 };     /* name, passwd, gecos, dir, shell in str */
	const unsigned w = e->bits == 64 ? 8u : 4u;
	const uint32_t id = 1000;
	uint8_t blk[48];
	uint64_t p[5];
	unsigned k, at = 0;

	if (len < sizeof str)
		return 34;                              /* ERANGE */
	if (!kgenome_emu_mem_wr(e, buf, str, (unsigned)sizeof str))
		return 14;                              /* EFAULT */
	for (k = 0; k < 5u; k++)
		p[k] = buf + off[k];
	memset(blk, 0, sizeof blk);
	memcpy(blk, &p[0], w);
	memcpy(blk + w, &p[1], w);
	at = 2u * w;
	memcpy(blk + at, &id, 4u);
	memcpy(blk + at + 4u, &id, 4u);
	at += 8u;
	for (k = 2; k < 5u; k++, at += w)
		memcpy(blk + at, &p[k], w);
	return kgenome_emu_mem_wr(e, pwd, blk, at) ? 0 : 14;
}
