/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <gnutls/abstract.h>
#include <gnutls/gnutls.h>

#include "libknot/dnssec/binary.h"
#include "libknot/errcode.h"
#include "libknot/dnssec/key.h"
#include "libknot/dnssec/key/dnskey.h"
#include "libknot/dnssec/key/internal.h"
#include "libknot/dnssec/key/privkey.h"
#include "libknot/dnssec/pem.h"
#include "libknot/dnssec/shared/shared.h"

/* -- public API ----------------------------------------------------------- */

_public_
int dnssec_key_load_pkcs8(dnssec_key_t *key, const dnssec_binary_t *pem,
                          const char *password)
{
	if (!key || !pem || !pem->data) {
		return KNOT_EINVAL;
	}

	if (dnssec_key_get_algorithm(key) == 0) {
		return KNOT_INVALID_KEY_ALGORITHM;
	}

	gnutls_privkey_t privkey = NULL;
	gnutls_x509_privkey_t x509 = NULL;
	int r = privkey_from_pem(pem, password, &privkey, &x509);
	if (r != KNOT_EOK) {
		return r;
	}

	r = key_set_private_key(key, privkey, x509);
	if (r != KNOT_EOK) {
		gnutls_privkey_deinit(privkey);
		return r;
	}

	return KNOT_EOK;
}
