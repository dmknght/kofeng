/* stub.c - the two kernel names the give_root case imports, so a userland PIE can call them through its PLT (lgcause ground truth). */
struct cred { int usage; long uid, gid, suid, sgid; };
static struct cred one;
struct cred *prepare_creds(void) { return &one; }
int commit_creds(struct cred *c) { return c ? 0 : -1; }
