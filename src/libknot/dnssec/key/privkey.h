/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include <gnutls/abstract.h>
#include <gnutls/x509.h>

#include "libknot/dnssec/key.h"

/*!
 * Load a private key into a DNSSEC key, create a public part if necessary.
 *
 * If the public key is not loaded, at least an algorithm must be set.
 *
 * Updates private key, public key, RDATA, and key identifiers.
 *
 * \param key      DNSSEC key to be updated.
 * \param privkey  Private key to be set.
 * \param x509     X.509 key the private key was imported from (owned by
 *                 privkey), or NULL if not available.
 *
 * \return Error code, KNOT_EOK if successful.
 */
int key_set_private_key(dnssec_key_t *key, gnutls_privkey_t privkey,
                        gnutls_x509_privkey_t x509);

/*!
 * Load a private key from PEM.
 *
 * \param[in]  pem       PEM binary data.
 * \param[in]  password  Password (or NULL).
 * \param[out] key       Resulting private key.
 * \param[out] x509      Optional: X.509 key the private key was imported from.
 *                       It is owned by the private key, don't free it.
 *
 * \return Error code, KNOT_EOK if successful.
 */
int privkey_from_pem(const dnssec_binary_t *pem, const char *password,
                     gnutls_privkey_t *key, gnutls_x509_privkey_t *x509);

/*!
 * Export a private key to PEM.
 *
 * Prefers the X.509 key if available, as converting a private key to X.509
 * may lose some data (e.g. ML-DSA seed).
 *
 * \param[in]  key       Private key.
 * \param[in]  x509      X.509 key the private key was imported from, or NULL.
 * \param[in]  password  Password (or NULL).
 * \param[out] pem       Resulting PEM.
 *
 * \return Error code, KNOT_EOK if successful.
 */
int privkey_to_pem(gnutls_privkey_t key, gnutls_x509_privkey_t x509,
                   const char *password, dnssec_binary_t *pem);
