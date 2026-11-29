/*
 * wfid.h - the Windows half of kof_fid_of. See wfid.c.
 *
 * There is nothing here but an include, and that is the point: the contract is
 * declared once in fidset.h, beside the struct it fills, and this file exists
 * so the Windows collector has a header of its own the way libkoforbit/antarc has
 * afid.h. A caller includes neither - it includes fidset.h and calls the name.
 */

#ifndef KOFGRILLE_WFID_H
#define KOFGRILLE_WFID_H

#include "../fridge/fidset.h"

/* The identity of an OPEN file handle (a HANDLE): the running image of kof_self_running. Non-zero on success. */
int kof_fid_of_handle(void *handle, struct kof_fid *out);

#endif /* KOFGRILLE_WFID_H */
