/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include <stdbool.h>

#include "contrib/time.h"
#include "libknot/dnssec/key.h"
#include "libknot/dnssec/keystore.h"
#include "knot/conf/conf.h"

/*!
 * KASP key timing information.
 */
typedef struct {
	knot_time_t created;		/*!< Time the key was generated/imported. */
	knot_time_t pre_active;		/*!< Signing start with new algorithm. */
	knot_time_t publish;		/*!< Time of DNSKEY record publication. */
	knot_time_t ready;		/*!< Start of RRSIG generation, waiting for parent zone. */
	knot_time_t active;		/*!< RRSIG records generating, other keys can be retired */
	knot_time_t retire_active;	/*!< Still active, but obsoleted. */
	knot_time_t retire;		/*!< End of RRSIG records generating. */
	knot_time_t post_active;	/*!< Still signing with old algorithm, not published. */
	knot_time_t revoke;		/*!< RFC 5011 state of KSK with 'revoked' flag and signed by self. */
	knot_time_t remove;		/*!< Time of DNSKEY record removal. */
} knot_kasp_key_timing_t;

/*!
 * Key parameters as writing in zone config file.
 */
typedef struct {
	char *id;
	knot_dname_t *dname;		/*!< Zone that was using the key. Relevant for trash keys only. */
	bool was_active;		/*!< The key was active when deleted. Relevant for trash keys only. */
	bool was_revoked;		/*!< The key was revoked before deletion. Relevant for trash keys only. */
	bool is_ksk;
	bool is_csk;
	bool is_pub_only;
	bool is_for_later;
	uint16_t keytag;
	uint8_t algorithm;
	dnssec_binary_t public_key;
	knot_kasp_key_timing_t timing;
} key_params_t;

/*!
 * Zone key.
 */
typedef struct {
	char *id;			/*!< Keystore unique key ID. */
	dnssec_key_t *key;		/*!< Instance of the key. */
	knot_kasp_key_timing_t timing;	/*!< Key timing information. */
	bool is_pub_only;
	bool is_for_later;
	bool is_ksk;
	bool is_zsk;
} knot_kasp_key_t;

typedef struct {
	dnssec_keystore_t *keystore;
	const char *name;
	const char *password;
	unsigned backend;
	bool ksk_only;
	bool key_label;
	size_t count;			/*!< Number of keystores configured. */
} knot_kasp_keystore_t;

/*!
 * Parent for DS checks.
 */
typedef struct {
	conf_remote_t *addr;
	size_t addrs;
} knot_kasp_parent_t;

knot_dynarray_declare(parent, knot_kasp_parent_t, DYNARRAY_VISIBILITY_NORMAL, 3)

/*!
 * Set of DNSSEC key related records.
 */
typedef struct {
	knot_rrset_t dnskey;
	knot_rrset_t cdnskey;
	knot_rrset_t cds;
	knot_rrset_t rrsig;
} key_records_t;

/*!
 * Key and signature policy.
 */
typedef struct {
	bool manual;
	bool deleg_aware;
	char *string;
	// DNSKEY
	dnssec_key_algorithm_t algorithm;
	uint16_t ksk_size;
	uint16_t zsk_size;
	uint32_t dnskey_ttl;
	uint32_t zsk_lifetime;              // like knot_time_t
	uint32_t ksk_lifetime;              // like knot_time_t
	uint32_t delete_delay;              // like knot_timediff_t
	uint32_t trash_delay;               // like knot_timediff_t
	bool reuse_trash_keys;
	bool ksk_shared;
	bool single_type_signing;
	bool sts_default;                   // single-type-signing was set to default value
	// RRSIG
	bool reproducible_sign;             // (EC)DSA creates reproducible signatures
	uint32_t rrsig_lifetime;            // like knot_time_t
	uint32_t rrsig_refresh_before;      // like knot_timediff_t
	uint32_t rrsig_prerefresh;          // like knot_timediff_t
	// NSEC3
	bool nsec3_enabled;
	bool nsec3_opt_out;
	int64_t nsec3_salt_lifetime;       // like knot_time_t
	uint16_t nsec3_iterations;
	uint8_t nsec3_salt_length;
	// zone
	uint32_t zone_maximal_ttl;          // like knot_timediff_t
	uint32_t saved_max_ttl;
	uint32_t saved_key_ttl;
	// data propagation delay
	uint32_t propagation_delay;         // like knot_timediff_t
	// various
	uint32_t ksk_sbm_timeout;           // like knot_time_t
	uint32_t ksk_sbm_check_interval;    // like knot_time_t
	uint32_t ksk_sbm_delay;
	unsigned cds_cdnskey_publish;
	dnssec_key_digest_t cds_dt;         // digest type for CDS
	parent_dynarray_t parents;
	uint16_t signing_threads;
	bool ds_push;
	bool has_dnskey_sync;
	bool offline_ksk;
	bool incremental;
	unsigned unsafe;
	uint32_t keytag_remain;
	uint32_t keytag_modulo;
	struct {
		uint64_t random;
		int64_t value;
		bool percent;
	} jitter;
} knot_kasp_policy_t;
// TODO make the time parameters knot_timediff_t ??

inline static uint32_t rrsig_pre_refresh_dflt(uint32_t rrsig_lifetime)
{
	return 0.005 * rrsig_lifetime;
}

inline static uint32_t rrsig_refresh_dflt(uint32_t rrsig_lifetime, uint32_t propagation_delay,
                                          uint32_t zone_maximal_ttl)
{
	uint32_t minimum = propagation_delay + zone_maximal_ttl;
	uint32_t reserve = 0.1 * rrsig_lifetime;
	return minimum + reserve;
}

inline static uint32_t rrsig_refresh(knot_kasp_policy_t *policy, int64_t val_from_conf)
{
	uint32_t val = val_from_conf;
	if (val_from_conf == YP_NIL) {
		val = rrsig_refresh_dflt(policy->rrsig_lifetime, policy->propagation_delay,
		                         policy->zone_maximal_ttl);
	}
	val += conf_jitter(policy->jitter.value, policy->jitter.percent,
	                   policy->jitter.random, val);
	return val;
}
