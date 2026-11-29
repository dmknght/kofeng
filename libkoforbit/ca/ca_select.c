/*
 * ca_select.c - P1: which profile, and which strategies run. A PURE function of the probe.
 *
 * THE DECISION TABLE, read from the top; every row whose condition holds adds its profile and strategies
 * (rows are not exclusive: a Linux web server is LX_ENDPOINT + SV_WEB).
 *
 *   row  condition                                         profile      strategies
 *   L1   platform is Linux                                 LX_ENDPOINT  INVENTORY USERS PACKAGES NET KMOD PROC
 *                                                                       PID_PROBE STARTUP FILES SCAN_FILES
 *   W1   platform is Windows                               W_ENDPOINT   INVENTORY USERS PACKAGES NET KMOD PROC
 *                                                                       STARTUP FILES SCAN_FILES
 *   S1   a listener's host service name is a web service   SV_WEB       (phase 2: docroot scan)
 *   S2   ... a file service                                SV_FILE      (phase 2)
 *   S3   ... a database                                    SV_DB        (phase 2)
 *   S4   ... a remote shell                                SV_SSH       (phase 2)
 *   S5   ... mail                                          SV_MAIL      (phase 2)
 *   S6   Windows with IIS configured                       SV_WEB       (phase 2)
 *
 * WHERE THE SERVICE NAME COMES FROM. Not from a table of program names in this file: the probe reads the
 * listening ports and names each from the HOST's own service table (/etc/services on Linux), which is the
 * trusted data of design.md sec. 0 item 3. What is here is only which IANA service names make which profile.
 * TODO(owner): the name sets below are the profile's definition, to be confirmed; a profile only CHOOSES
 * strategies, it never raises a finding, so a name missing here costs coverage of phase 2, not a detection.
 *
 * Nothing is read, nothing is written but *plan: the same probe gives the same plan (tested).
 */
#include <string.h>

#include "ca.h"
#include "kofevt.h"

#define S_LX (KOF_CA_S_INVENTORY | KOF_CA_S_USERS | KOF_CA_S_PACKAGES | KOF_CA_S_NET | KOF_CA_S_KMOD | \
	      KOF_CA_S_PROC | KOF_CA_S_PID_PROBE | KOF_CA_S_STARTUP | KOF_CA_S_FILES | KOF_CA_S_SCAN_FILES)
#define S_W  (KOF_CA_S_INVENTORY | KOF_CA_S_USERS | KOF_CA_S_PACKAGES | KOF_CA_S_NET | KOF_CA_S_KMOD | \
	      KOF_CA_S_PROC | KOF_CA_S_STARTUP | KOF_CA_S_FILES | KOF_CA_S_SCAN_FILES)

struct svc_row {
	const char *row;
	uint32_t    profile;
	const char *names;   /* space separated, each between spaces */
};

static const struct svc_row svc_rows[] = {
	{ "S1", KOF_CA_P_SV_WEB,  " http https http-alt webcache https-alt " },
	{ "S2", KOF_CA_P_SV_FILE, " ftp ftps microsoft-ds netbios-ssn nfs sunrpc rsync " },
	{ "S3", KOF_CA_P_SV_DB,   " mysql postgresql ms-sql-s oracle mongodb redis " },
	{ "S4", KOF_CA_P_SV_SSH,  " ssh telnet " },
	{ "S5", KOF_CA_P_SV_MAIL, " smtp submission imap imaps pop3 pop3s " },
};

static int name_in(const char *set, const char *name)
{
	char want[40];
	size_t n = strlen(name);

	if (!n || n > sizeof want - 3)
		return 0;
	want[0] = ' ';
	memcpy(want + 1, name, n);
	want[n + 1] = ' ';
	want[n + 2] = 0;
	return strstr(set, want) != NULL;
}

static void add(struct kof_ca_plan *plan, const char *row, uint32_t prof, uint32_t strat)
{
	plan->profiles |= prof;
	plan->strategies |= strat;
	if (plan->n_why < KOF_CA_PLAN_ROWS)
		plan->why[plan->n_why++] = row;
}

int kof_ca_select(const struct kof_ca_probe *probe, struct kof_ca_plan *plan)
{
	size_t r;
	uint32_t i;

	memset(plan, 0, sizeof *plan);
	if (!probe)
		return 0;
	if (probe->platform == KOF_PLAT_LINUX)
		add(plan, "L1", KOF_CA_P_LX_ENDPOINT, S_LX);
	if (probe->platform == KOF_PLAT_WINDOWS)
		add(plan, "W1", KOF_CA_P_W_ENDPOINT, S_W);
	for (r = 0; r < sizeof svc_rows / sizeof svc_rows[0]; r++) {
		for (i = 0; i < probe->n_listen && i < KOF_CA_PROBE_LISTEN; i++) {
			if (name_in(svc_rows[r].names, probe->listen[i].service)) {
				add(plan, svc_rows[r].row, svc_rows[r].profile, 0);
				break;
			}
		}
	}
	if (probe->platform == KOF_PLAT_WINDOWS && probe->iis)
		add(plan, "S6", KOF_CA_P_SV_WEB, 0);
	return 0;
}

const char *kof_ca_profile_name(uint32_t bit)
{
	switch (bit) {
	case KOF_CA_P_LX_ENDPOINT: return "LX_ENDPOINT";
	case KOF_CA_P_W_ENDPOINT:  return "W_ENDPOINT";
	case KOF_CA_P_SV_WEB:      return "SV_WEB";
	case KOF_CA_P_SV_FILE:     return "SV_FILE";
	case KOF_CA_P_SV_DB:       return "SV_DB";
	case KOF_CA_P_SV_SSH:      return "SV_SSH";
	case KOF_CA_P_SV_MAIL:     return "SV_MAIL";
	default:                   return "";
	}
}

const char *kof_ca_strategy_name(uint32_t bit)
{
	switch (bit) {
	case KOF_CA_S_INVENTORY:  return "inventory";
	case KOF_CA_S_USERS:      return "users";
	case KOF_CA_S_PACKAGES:   return "packages";
	case KOF_CA_S_NET:        return "net";
	case KOF_CA_S_KMOD:       return "kmod";
	case KOF_CA_S_PROC:       return "proc";
	case KOF_CA_S_PID_PROBE:  return "pid_probe";
	case KOF_CA_S_STARTUP:    return "startup";
	case KOF_CA_S_FILES:      return "files";
	case KOF_CA_S_SCAN_FILES: return "scan_files";
	default:                  return "";
	}
}
