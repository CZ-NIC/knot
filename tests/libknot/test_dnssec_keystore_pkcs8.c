/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <tap/basic.h>
#include <tap/files.h>
#include <gnutls/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "libknot/errcode.h"
#include "libknot/dnssec/key.h"
#include "libknot/dnssec/keystore.h"
#include "libknot/dnssec/pem.h"
#include "libknot/dnssec/sample_keys.h"

static char *make_subdir(const char *base, const char *name)
{
	char *path = NULL;
	if (asprintf(&path, "%s/%s", base, name) == -1) {
		return NULL;
	}
	(void)mkdir(path, 0700);
	return path;
}

static dnssec_keystore_t *open_store(const char *dir, const char *password)
{
	dnssec_keystore_t *store = NULL;
	if (dir == NULL ||
	    dnssec_keystore_init_pkcs8(&store) != KNOT_EOK ||
	    dnssec_keystore_init(store, dir) != KNOT_EOK ||
	    dnssec_keystore_open(store, dir, password) != KNOT_EOK) {
		dnssec_keystore_deinit(store);
		return NULL;
	}
	return store;
}

/*!
 * Get a stored key in a canonical (decrypted, re-exported) PEM form.
 */
static int stored_pem(const char *dir, const char *id, const char *password,
                      dnssec_binary_t *pem)
{
	char path[4096];
	(void)snprintf(path, sizeof(path), "%s/%s.pem", dir, id);
	FILE *file = fopen(path, "r");
	if (file == NULL) {
		return KNOT_ENOENT;
	}
	uint8_t buf[16384];
	dnssec_binary_t raw = { .data = buf, .size = fread(buf, 1, sizeof(buf), file) };
	fclose(file);

	gnutls_x509_privkey_t key = NULL;
	int r = dnssec_pem_to_x509(&raw, &key, password);
	if (r == KNOT_EOK) {
		r = dnssec_pem_from_x509(key, pem, NULL);
		gnutls_x509_privkey_deinit(key);
	}
	return r;
}

/*!
 * Copy a key between keystores the same way as zone backup does and check
 * that the stored private key is preserved exactly (e.g. ML-DSA seed).
 */
static void test_set_private(const char *name, const key_parameters_t *params)
{
	char *tmp = test_tmpdir();
	char *dir_src = make_subdir(tmp, "src");
	char *dir_dst = make_subdir(tmp, "dst");
	const char *password = "secret";

	dnssec_keystore_t *src = open_store(dir_src, NULL);
	dnssec_keystore_t *dst = open_store(dir_dst, password);
	ok(src != NULL && dst != NULL, "%s: open keystores", name);

	char *id = NULL;
	int r = dnssec_keystore_import(src, &params->pem, &id);
	ok(r == KNOT_EOK, "%s: import", name);

	dnssec_key_t *key = NULL;
	dnssec_key_new(&key);
	dnssec_key_set_algorithm(key, params->algorithm);
	r = dnssec_keystore_get_private(src, id, key);
	ok(r == KNOT_EOK, "%s: get private key", name);

	r = dnssec_keystore_set_private(dst, key);
	ok(r == KNOT_EOK, "%s: set private key", name);

	dnssec_binary_t pem_src = { 0 }, pem_dst = { 0 };
	r = stored_pem(dir_src, id, NULL, &pem_src);
	r |= stored_pem(dir_dst, id, password, &pem_dst);
	ok(r == KNOT_EOK && dnssec_binary_cmp(&pem_src, &pem_dst) == 0,
	   "%s: private key preserved", name);

	dnssec_binary_free(&pem_src);
	dnssec_binary_free(&pem_dst);
	dnssec_key_free(key);
	free(id);
	dnssec_keystore_deinit(src);
	dnssec_keystore_deinit(dst);
	test_rm_rf(dir_src);
	test_rm_rf(dir_dst);
	free(dir_src);
	free(dir_dst);
	free(tmp);
}

int main(void)
{
	plan_lazy();

	test_set_private("ECDSA", &SAMPLE_ECDSA_P256_SHA256_KEY);
	test_set_private("ED25519", &SAMPLE_ED25519_KEY);
#ifdef HAVE_MLDSA44
	test_set_private("MLDSA44", &SAMPLE_MLDSA44_KEY);
#endif

	char *dir = test_tmpdir();
	if (!dir) {
		return 1;
	}

	// create context

	dnssec_keystore_t *store = NULL;
	int r = dnssec_keystore_init_pkcs8(&store);
	ok(r == KNOT_EOK, "dnssec_keystore_init_pkcs8()");

	r = dnssec_keystore_init(store, dir);
	ok(r == KNOT_EOK, "init");

	r = dnssec_keystore_open(store, dir, NULL);
	ok(r == KNOT_EOK, "open");

	// writing new content

	char *id_A = NULL;
	r = dnssec_keystore_generate(store, DNSSEC_KEY_ALGORITHM_RSA_SHA256,
	                             1024, NULL, &id_A);
	ok(r == KNOT_EOK, "generate A");

	char *id_B = NULL;
	r = dnssec_keystore_generate(store, DNSSEC_KEY_ALGORITHM_RSA_SHA256,
	                             1024, NULL, &id_B);
	ok(r == KNOT_EOK, "generate B");

	// reading existing content

	dnssec_key_t *key = NULL;
	dnssec_key_new(&key);
	dnssec_key_set_algorithm(key, DNSSEC_KEY_ALGORITHM_RSA_SHA256);
	r = dnssec_keystore_get_private(store, id_A, key);
	ok(r == KNOT_EOK, "read A");
	dnssec_key_free(key);

	dnssec_key_new(&key);
	dnssec_key_set_algorithm(key, DNSSEC_KEY_ALGORITHM_RSA_SHA256);
	r = dnssec_keystore_get_private(store, id_B, key);
	ok(r == KNOT_EOK, "read B");
	dnssec_key_free(key);

	// content removal

	r = dnssec_keystore_remove(store, id_A);
	ok(r == KNOT_EOK, "remove A");

	dnssec_key_new(&key);
	dnssec_key_set_algorithm(key, DNSSEC_KEY_ALGORITHM_RSA_SHA256);
	r = dnssec_keystore_get_private(store, id_A, key);
	ok(r == KNOT_ENOENT, "read removed");
	dnssec_key_free(key);

	// cleanup

	free(id_A);
	free(id_B);

	r = dnssec_keystore_close(store);
	ok(r == KNOT_EOK, "close");

	r = dnssec_keystore_deinit(store);
	ok(r == KNOT_EOK, "deinit");

	test_rm_rf(dir);
	free(dir);

	return 0;
}
