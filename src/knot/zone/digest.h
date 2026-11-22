/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include <string.h>

#include "contrib/zis2_tree.h"
#include "knot/zone/contents.h"

struct zone_update;

/*!
 * \brief Clear persistent ZONEMD computation context.
 */
void zone_contents_digest_clear(zone_contents_digest_t *dig);

/*!
 * \brief Compute hash over whole zone by concatenating RRSets in wire format.
 *
 * \param contents        Zone contents to digest.
 * \param update          Alternative: incremental zone update to digest.
 * \param algorithm       Algorithm to use.
 * \param scheme          Scheme to use.
 * \param ignore_dnssec   Skip DNSSEC-related records while computing the digest.
 * \param validate        Serves for ZONEMD verification (not generation).
 * \param duration        Output: computation duration in millis [ms].
 * \param meminfo         Output: textual summary of occupied persistent memory.
 * \param out_digest      Output: computed hash of size dnssec_digest_length(algorithm), must be pre-allocated.
 *
 * \return KNOT_E*
 */
int zone_contents_digest(zone_contents_t *contents,
                         struct zone_update *update,
                         int algorithm, int scheme,
                         bool ignore_dnssec, bool validate,
                         double *duration, char meminfo[256],
                         uint8_t *out);

/*!
 * \brief Check whether exactly one ZONEMD exists in the zone, is valid and matches given algorithm.
 *
 * \note Special value 255 of algorithm means that ZONEMD shall not exist.
 *
 * \param contents       Zone contents to be verified.
 * \param alg            Required algorithm of the ZONEMD.
 * \param scheme         Required scheme of ZONEMD.
 */
bool zone_contents_digest_exists(const zone_contents_t *contents, int alg, int scheme);

/*!
 * \brief Verify zone dgest in ZONEMD record.
 *
 * \param contents        Zone contents ot be verified.
 * \param update          Alternative: incremental zone update to digest.
 * \param ignore_dnssec   Skip DNSSEC-related records while computing the digest.
 *
 * \retval KNOT_EEMPTYZONE  The zone is empty.
 * \retval KNOT_ENOENT      There is no ZONEMD in contents' apex.
 * \retval KNOT_ENOTSUP     None of present ZONEMD is supported (scheme+algorithm+SOAserial).
 * \retval KNOT_ESEMCHECK   Duplicate ZONEMD with identical scheme+algorithm pair.
 * \retval KNOT_EFEWDATA    Error in hash length.
 * \retval KNOT_EMALF       The computed hash differs from ZONEMD.
 * \return KNOT_E*
 */
int zone_contents_digest_verify(zone_contents_t *contents, struct zone_update *update, bool ignore_dnssec);

/*!
 * \brief Add ZONEMD record to zone_update.
 *
 * \param update        Update with contents to be digested.
 * \param algorithm     ZONEMD algorithm.
 * \param scheme        ZONEMD scheme.
 * \param placeholder   Don't calculate, just put placeholder (if ZONEMD not yet present).
 *
 * \note Special value 255 of algorithm means to remove ZONEMD.
 *
 * \return KNOT_E*
 */
int zone_update_add_digest(struct zone_update *update, int algorithm, int scheme, bool placeholder);
