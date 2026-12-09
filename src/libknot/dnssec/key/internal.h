/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include <gnutls/abstract.h>
#include <gnutls/x509.h>
#include <stdint.h>

#include "libknot/dnssec/key.h"

/*!
 * DNSSEC key.
 */
struct dnssec_key {
	uint8_t *dname;
	dnssec_binary_t rdata;

	gnutls_pubkey_t public_key;
	gnutls_privkey_t private_key;
	/*!
	 * X.509 key the private key was imported from, if known (borrowed,
	 * released together with private_key). Exporting via this handle
	 * preserves data lost by gnutls_privkey_export_x509(), e.g. ML-DSA seed.
	 */
	gnutls_x509_privkey_t private_x509;
	unsigned bits;
};
