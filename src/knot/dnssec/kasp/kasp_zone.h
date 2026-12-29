/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include "knot/dnssec/kasp/kasp_db.h"
#include "knot/zone/contents.h"
#include "libknot/dnssec/keystore.h"

typedef struct {
	knot_dname_t *dname;

	knot_kasp_key_t *keys;
	size_t num_keys;

	dnssec_binary_t nsec3_salt;
	knot_time_t nsec3_salt_created;
} knot_kasp_zone_t;

/*!
 * \brief Determine and set DNSKEY flags by trial-and-error using known keytag.
 *
 * \param key      Key with the public key and algorithm set.
 * \param keytag   Known keytag of the key.
 *
 * \retval KNOT_EOK     The matching flags have been set.
 * \retval KNOT_EMALF   No flags match, i.e. the keytag belongs to another key.
 */
int dnskey_guess_flags(dnssec_key_t *key, uint16_t keytag);

int params2kaspkey(const knot_dname_t *dname, key_params_t *params,
                   knot_kasp_key_t *key);

int kasp_zone_load(knot_kasp_zone_t *zone,
                   const knot_dname_t *zone_name,
                   knot_lmdb_db_t *kdb,
                   bool *kt_cfl);

int kasp_zone_save(const knot_kasp_zone_t *zone,
		   const knot_dname_t *zone_name,
		   knot_lmdb_db_t *kdb);

int kasp_zone_append(knot_kasp_zone_t *zone,
		     const knot_kasp_key_t *appkey);

void kasp_zone_clear(knot_kasp_zone_t *zone);
void kasp_zone_free(knot_kasp_zone_t **zone);

void free_key_params(key_params_t *parm);

void zone_deinit_keystore(knot_kasp_keystore_t **keystores);

int zone_init_keystore(conf_t *conf, conf_val_t *policy_id, conf_val_t *keystore_id,
                       knot_kasp_keystore_t **keystores);

inline static void deinit_all_keystores(knot_kasp_keystore_t **keystores)
{
	zone_deinit_keystore(keystores);
}

int init_all_keystores(conf_t *conf, knot_kasp_keystore_t **keystores);

int kasp_zone_keys_from_rr(knot_kasp_zone_t *zone,
                           const knot_rdataset_t *zone_dnskey,
                           bool policy_single_type_signing,
                           bool *keytag_conflict);

int kasp_zone_from_contents(knot_kasp_zone_t *zone,
                            const zone_contents_t *contents,
                            bool policy_single_type_signing,
                            bool policy_nsec3,
                            uint16_t *policy_nsec3_iters,
                            bool *keytag_conflict);
