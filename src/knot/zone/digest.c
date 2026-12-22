/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <stdio.h>

#include "knot/zone/digest.h"

#include "knot/common/log.h"
#include "knot/dnssec/rrset-sign.h"
#include "knot/updates/zone-update.h"
#include "contrib/wire_ctx.h"
#include "libknot/dnssec/digest.h"
#include "libknot/libknot.h"

#define DIGEST_BUF_MIN 4096

/*! \brief Non-persistent context for one digest computation event. */
typedef struct {
	size_t buf_size;
	uint8_t *buf;
	bool ignore_dnssec;
} contents_digest_ctx_t;

void zone_contents_digest_clear(zone_contents_digest_t *dig)
{
	if (dig == NULL || dig->ctx == NULL) {
		return;
	}
	if (dig->scheme == ZONEMD_SCHEME_SIMPLE) {
		dnssec_digest_clear(dig->ctx);
	} else if (dig->scheme == ZONEMD_SCHEME_MERKLE3) {
		zis2_tree_free(dig->ctx);
	}
	memset(dig, 0, sizeof(*dig));
}

static bool supported_zonemd(const knot_rdata_t *zonemd)
{
	int alg = knot_zonemd_algorithm(zonemd);
	int sch = knot_zonemd_scheme(zonemd);
	return ((alg == KNOT_ZONEMD_ALGORITHM_SHA384 || alg == KNOT_ZONEMD_ALGORITHM_SHA512) &&
	        (sch == KNOT_ZONEMD_SCHEME_SIMPLE || sch == KNOT_ZONEMD_SCHEME_MERKLE3));
}

static int hash_cb(uint8_t *out, const uint8_t *in, size_t amount, void *ctx, int algorithm)
{
	(void)ctx;
	dnssec_binary_t in_bin = { .size = amount, .data = (void *)in };
	return dnssec_digest_fast(algorithm, &in_bin, out);
}

static int digest_rrset(knot_rrset_t *rrset, bool is_apex, bool remove, zone_contents_digest_t *dctx, contents_digest_ctx_t *ctx)
{
	// ignore apex ZONEMD
	if (is_apex && rrset->type == KNOT_RRTYPE_ZONEMD) {
		return KNOT_EOK;
	}

	// ignore DNSSEC if verifying on signer
	if (ctx->ignore_dnssec && knot_rrtype_is_dnssec(rrset->type)) {
		return KNOT_EOK;
	}

	// ignore RRSIGs of apex ZONEMD
	if (is_apex && rrset->type == KNOT_RRTYPE_RRSIG) {
		knot_rdataset_t cpy = rrset->rrs, zonemd_rrsig = { 0 };
		int ret = knot_rdataset_copy(&rrset->rrs, &cpy, NULL);
		if (ret != KNOT_EOK) {
			return ret;
		}

		ret = knot_synth_rrsig(KNOT_RRTYPE_ZONEMD, &rrset->rrs, &zonemd_rrsig, NULL);
		if (ret == KNOT_EOK) {
			ret = knot_rdataset_subtract(&rrset->rrs, &zonemd_rrsig, NULL);
			knot_rdataset_clear(&zonemd_rrsig, NULL);
		}
		if (ret != KNOT_EOK && ret != KNOT_ENOENT) {
			knot_rdataset_clear(&rrset->rrs, NULL);
			return ret;
		}
	}

	size_t buf_req = knot_rrset_size_estimate(rrset);
	if (buf_req > ctx->buf_size) {
		uint8_t *newbuf = realloc(ctx->buf, buf_req);
		if (newbuf == NULL) {
			return KNOT_ENOMEM;
		}
		ctx->buf = newbuf;
		ctx->buf_size = buf_req;
	}

	int ret = knot_rrset_to_wire_extra(rrset, ctx->buf, ctx->buf_size, 0,
	                                   NULL, KNOT_PF_ORIGTTL);

	// cleanup apex RRSIGs mess
	if (is_apex && rrset->type == KNOT_RRTYPE_RRSIG) {
		knot_rdataset_clear(&rrset->rrs, NULL);
	}

	if (ret < 0) {
		return ret;
	}

	// digest serialized RRSet
	dnssec_binary_t bufbin = { ret, ctx->buf };
	if (dctx->scheme == ZONEMD_SCHEME_SIMPLE) {
		return dnssec_digest(dctx->ctx, &bufbin);
	} else if (dctx->scheme == ZONEMD_SCHEME_MERKLE3) {
		uint8_t rrhash[dnssec_digest_length(dctx->algorithm)];
		ret = dnssec_digest_fast(dctx->algorithm, &bufbin, rrhash);
		if (ret == KNOT_EOK && remove) {
			ret = zis2_tree_rem(dctx->ctx, rrhash);
		} else if (ret == KNOT_EOK) {
			ret = zis2_tree_add(dctx->ctx, rrhash);
		}
		return ret;
	} else {
		assert(0);
		return KNOT_EINVAL;
	}
}

int zone_contents_digest(zone_contents_t *contents,
                         struct zone_update *update,
                         int algorithm, int scheme,
                         bool ignore_dnssec, bool validate,
                         double *duration, char meminfo[256],
                         uint8_t *out)
{
	if (out == NULL || (contents == NULL) == (update == NULL)) {
		return KNOT_EINVAL;
	}

	zone_contents_digest_t *dctx = &contents->digest[validate];
	if (contents == NULL) {
		dctx = &update->new_cont->digest[validate];
	}

	if (algorithm != dctx->algorithm || scheme != dctx->scheme) {
		zone_contents_digest_clear(dctx);
		dctx->algorithm = algorithm;
		dctx->scheme = scheme;
	}

	contents_digest_ctx_t ctx = {
		.buf_size = DIGEST_BUF_MIN,
		.buf = malloc(DIGEST_BUF_MIN),
		.ignore_dnssec = ignore_dnssec,
	};
	if (ctx.buf == NULL) {
		return KNOT_ENOMEM;
	}

	bool incremental = (scheme == ZONEMD_SCHEME_MERKLE3 && dctx->ctx != NULL && update != NULL && (update->flags & UPDATE_INCREMENTAL));

	int ret = KNOT_EOK;
	if (scheme == ZONEMD_SCHEME_SIMPLE) {
		ret = dnssec_digest_init(algorithm, (dnssec_digest_ctx_t **)&dctx->ctx);
		if (ret != KNOT_EOK) {
			goto finish;
		}
	} else if (scheme == ZONEMD_SCHEME_MERKLE3) {
		if (dctx->ctx == NULL) {
			dctx->ctx = zis2_tree_new(3, dnssec_digest_length(algorithm), algorithm, NULL);
			if (dctx->ctx == NULL) {
				ret = KNOT_ENOMEM;
				goto finish;
			}
		} else if (zis2_tree_algorithm(dctx->ctx) != algorithm) {
			incremental = false;
		}
	}

	struct timespec beg = time_now();

	if (scheme == ZONEMD_SCHEME_MERKLE3) {
		zone_update_it_t it = { 0 };
		ret = zone_update_it_begin(&it, update, incremental ? (UPDATE_IT_BOTH | UPDATE_IT_FULL_RRS) : UPDATE_IT_NEWZONE);
		while (ret == KNOT_EOK && !zone_update_it_finished(&it)) {
			knot_rrset_t *rr = zone_update_it_val(&it);
			ret = digest_rrset(rr, zone_update_it_apex(&it), !zone_update_it_addition(&it), dctx, &ctx);
			zone_update_it_next(&it);
		}
		ret = zone_update_it_free(&it, ret);
	} else {
		if (contents == NULL) {
			contents = update->new_cont;
		}

		zone_tree_sorted2rr_it_t it = { 0 };
		ret = zone_tree_sorted2rr_it_begin(contents->nodes, contents->nsec3_nodes, &it);
		bool is_apex = true;

		while (!zone_tree_sorted2rr_it_finished(&it) && ret == KNOT_EOK) {
			knot_rrset_t rr = zone_tree_sorted2rr_it_val(&it);
			if (is_apex && !knot_dname_is_equal(rr.owner, contents->apex->owner)) {
				is_apex = false;
			}

			ret = digest_rrset(&rr, is_apex, false, dctx, &ctx);
			zone_tree_sorted2rr_it_next(&it);
		}
		zone_tree_sorted2rr_it_free(&it);
	}

	if (ret != KNOT_EOK) {
		zone_contents_digest_clear(dctx);
		free(ctx.buf);
		return ret;
	}

	if (scheme == ZONEMD_SCHEME_SIMPLE) {
		ret = dnssec_digest_finish2(dctx->ctx, out);
		dctx->ctx = NULL;
	} else if (scheme == ZONEMD_SCHEME_MERKLE3) {
		ret = zis2_tree_hash(dctx->ctx, hash_cb, NULL, out);
		snprintf(meminfo, 256, ", memory %zu B", zis2_tree_alloc_size(dctx->ctx));
	} else {
		assert(0);
		ret = KNOT_EINVAL;
	}
finish:
	free(ctx.buf);

	struct timespec end = time_now();
	*duration = time_diff_ms(&beg, &end);

	return ret;
}

static int verify_zonemd(const knot_rdata_t *zonemd, zone_contents_t *contents,
                         zone_update_t *update, bool ignore_dnssec, bool validate,
                         double *duration, char meminfo[256])
{
	uint8_t alg = knot_zonemd_algorithm(zonemd);
	uint8_t scheme = knot_zonemd_scheme(zonemd);
	size_t len = dnssec_digest_length(alg);
	uint8_t computed[len];
	int ret = zone_contents_digest(contents, update, alg, scheme, ignore_dnssec,
	                               validate, duration, meminfo, computed);
	if (ret != KNOT_EOK) {
		return ret;
	}

	if (len != knot_zonemd_digest_size(zonemd)) {
		ret = KNOT_EFEWDATA;
	} else if (memcmp(knot_zonemd_digest(zonemd), computed, len) != 0) {
		ret = KNOT_EMALF;
	}
	return ret;
}

static bool all_zero(const uint8_t * const str, const size_t len)
{
	for (const uint8_t *p = str; p != str + len; p++) {
		if (*p != 0) {
			return false;
		}
	}
	return true;
}

bool zone_contents_digest_exists(const zone_contents_t *contents, int alg, int scheme)
{
	if (alg == 0) {
		return true;
	}

	knot_rdataset_t *zonemd = node_rdataset(contents->apex, KNOT_RRTYPE_ZONEMD);

	if (alg == ZONE_DIGEST_REMOVE) {
		return (zonemd == NULL || zonemd->count == 0);
	}

	if (zonemd == NULL || zonemd->count != 1 || knot_zonemd_algorithm(zonemd->rdata) != alg ||
	    knot_zonemd_scheme(zonemd->rdata) != scheme) {
		return false;
	}

	if (knot_zonemd_soa_serial(zonemd->rdata) != zone_contents_serial(contents)) {
		return false;
	}

	const uint8_t *d = knot_zonemd_digest(zonemd->rdata);
	size_t ds = knot_zonemd_digest_size(zonemd->rdata);

	if (ds != dnssec_digest_length(alg) || all_zero(d, ds)) {
		return false;
	}

	return true;
}

static bool check_duplicate_schalg(const knot_rdataset_t *zonemd, int check_upto,
                                   uint8_t scheme, uint8_t alg)
{
	knot_rdata_t *check = zonemd->rdata;
	assert(check_upto <= zonemd->count);
	for (int i = 0; i < check_upto; i++) {
		if (knot_zonemd_scheme(check) == scheme &&
		    knot_zonemd_algorithm(check) == alg) {
			return false;
		}
		check = knot_rdataset_next(check);
	}
	return true;
}

int zone_contents_digest_verify(zone_contents_t *contents, struct zone_update *update, bool ignore_dnssec)
{
	if ((contents == NULL) == (update == NULL)) {
		return KNOT_EINVAL;
	}

	const zone_contents_t *relevant = (contents == NULL ? update->new_cont : contents);

	knot_rdataset_t *zonemd = node_rdataset(relevant->apex, KNOT_RRTYPE_ZONEMD);
	if (zonemd == NULL) {
		return KNOT_ENOENT;
	}

	uint32_t soa_serial = zone_contents_serial(relevant);

	knot_rdata_t *rr = zonemd->rdata, *supported = NULL;
	for (int i = 0; i < zonemd->count; i++) {
		if (supported_zonemd(rr) &&
		    knot_zonemd_digest_size(rr) > 0 &&
		    knot_zonemd_soa_serial(rr) == soa_serial) {
			supported = rr;
		}
		if (!check_duplicate_schalg(zonemd, i, knot_zonemd_scheme(rr),
		                            knot_zonemd_algorithm(rr))) {
			return KNOT_ESEMCHECK;
		}
		rr = knot_rdataset_next(rr);
	}

	double duration = 0.0;
	char meminfo[256] = { 0 };
	const knot_dname_t *zname = (contents == NULL ? update->zone->name : contents->apex->owner);

	int ret = supported == NULL ? KNOT_ENOTSUP : verify_zonemd(supported, contents, update, ignore_dnssec, true, &duration, meminfo);
	log_zone_debug(zname, "ZONEMD verified in %.02f seconds%s (%s)", duration / 1000.0, meminfo, knot_strerror(ret));
	return ret;
}

static ptrdiff_t zonemd_hash_offs(void)
{
	knot_rdata_t fake = { 0 };
	return knot_zonemd_digest(&fake) - fake.data;
}

int zone_update_add_digest(struct zone_update *update, int algorithm, int scheme, bool placeholder)
{
	if (update == NULL) {
		return KNOT_EINVAL;
	}

	double duration = 0.0;
	char meminfo[256] = { 0 };

	size_t dsize = dnssec_digest_length(algorithm);
	uint8_t digest[dsize];

	knot_rrset_t exists = node_rrset(update->new_cont->apex, KNOT_RRTYPE_ZONEMD);
	if (algorithm == ZONE_DIGEST_REMOVE) {
		return zone_update_remove(update, &exists);
	}
	if (placeholder) {
		if (!knot_rrset_empty(&exists) &&
		    !check_duplicate_schalg(&exists.rrs, exists.rrs.count,
		                            scheme, algorithm)) {
			return KNOT_EOK;
		}
		dsize = 1;
		digest[0] = 0;
	} else {
		int ret = zone_contents_digest(NULL, update, algorithm, scheme, false, false, &duration, meminfo, digest);
		log_zone_debug(update->zone->name, "ZONEMD computed in %.02f seconds%s (%s)", duration / 1000.0, meminfo, knot_strerror(ret));
		if (ret != KNOT_EOK) {
			return ret;
		}

		ret = zone_update_remove(update, &exists);
		if (ret != KNOT_EOK && ret != KNOT_ENOENT) {
			return ret;
		}
	}

	knot_rrset_t soa = node_rrset(update->new_cont->apex, KNOT_RRTYPE_SOA);

	uint8_t rdata[zonemd_hash_offs() + dsize], buf[KNOT_RRSET_STATIC_BUFSIZE(sizeof(rdata))];
	wire_ctx_t wire = wire_ctx_init(rdata, sizeof(rdata));
	wire_ctx_write_u32(&wire, knot_soa_serial(soa.rrs.rdata));
	wire_ctx_write_u8(&wire, scheme);
	wire_ctx_write_u8(&wire, algorithm);
	wire_ctx_write(&wire, digest, dsize);
	assert(wire.error == KNOT_EOK && wire_ctx_available(&wire) == 0);

	return zone_update_add(update, knot_rrset_static(buf, sizeof(buf), update->new_cont->apex->owner,
	                               KNOT_RRTYPE_ZONEMD, soa.ttl, rdata, sizeof(rdata), false));
}
