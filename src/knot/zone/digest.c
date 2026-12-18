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

typedef struct {
	size_t buf_size;
	uint8_t *buf;
	struct dnssec_digest_ctx *digest_ctx;
	bool ignore_dnssec;
} contents_digest_ctx_t;

static int digest_rrset(knot_rrset_t *rrset, bool is_apex, void *vctx)
{
	contents_digest_ctx_t *ctx = vctx;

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
	return dnssec_digest(ctx->digest_ctx, &bufbin);
}

int zone_contents_digest(const zone_contents_t *contents, int algorithm,
                         bool ignore_dnssec,
                         double *duration, char meminfo[256],
                         uint8_t **out_digest, size_t *out_size)
{
	if (out_digest == NULL || out_size == NULL) {
		return KNOT_EINVAL;
	}

	if (contents == NULL) {
		return KNOT_EEMPTYZONE;
	}

	contents_digest_ctx_t ctx = {
		.buf_size = DIGEST_BUF_MIN,
		.buf = malloc(DIGEST_BUF_MIN),
		.ignore_dnssec = ignore_dnssec,
	};
	if (ctx.buf == NULL) {
		return KNOT_ENOMEM;
	}

	int ret = dnssec_digest_init(algorithm, &ctx.digest_ctx);
	if (ret != KNOT_EOK) {
		free(ctx.buf);
		return ret;
	}

	struct timespec beg = time_now();

	zone_tree_sorted2rr_it_t it = { 0 };
	ret = zone_tree_sorted2rr_it_begin(contents->nodes, contents->nsec3_nodes, &it);
	bool is_apex = true;

	while (!zone_tree_sorted2rr_it_finished(&it) && ret == KNOT_EOK) {
		knot_rrset_t rr = zone_tree_sorted2rr_it_val(&it);
		if (is_apex && !knot_dname_is_equal(rr.owner, contents->apex->owner)) {
			is_apex = false;
		}

		ret = digest_rrset(&rr, is_apex, &ctx);
		zone_tree_sorted2rr_it_next(&it);
	}
	zone_tree_sorted2rr_it_free(&it);

	dnssec_binary_t res = { 0 };
	if (ret == KNOT_EOK) {
		ret = dnssec_digest_finish(ctx.digest_ctx, &res);
	} else {
		dnssec_digest_clear(ctx.digest_ctx);
	}
	free(ctx.buf);
	*out_digest = res.data;
	*out_size = res.size;

	struct timespec end = time_now();
	*duration = time_diff_ms(&beg, &end);
	meminfo[0] = '\0';

	return ret;
}

static int verify_zonemd(const knot_rdata_t *zonemd, const zone_contents_t *contents,
                         bool ignore_dnssec,
                         double *duration, char meminfo[256])
{
	uint8_t *computed = NULL;
	size_t comp_size = 0;
	int ret = zone_contents_digest(contents, knot_zonemd_algorithm(zonemd),
	                               ignore_dnssec,
	                               duration, meminfo,
	                               &computed, &comp_size);
	if (ret != KNOT_EOK) {
		return ret;
	}
	assert(computed);

	if (comp_size != knot_zonemd_digest_size(zonemd)) {
		ret = KNOT_EFEWDATA;
	} else if (memcmp(knot_zonemd_digest(zonemd), computed, comp_size) != 0) {
		ret = KNOT_EMALF;
	}
	free(computed);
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

bool zone_contents_digest_exists(const zone_contents_t *contents, int alg)
{
	if (alg == 0) {
		return true;
	}

	knot_rdataset_t *zonemd = node_rdataset(contents->apex, KNOT_RRTYPE_ZONEMD);

	if (alg == ZONE_DIGEST_REMOVE) {
		return (zonemd == NULL || zonemd->count == 0);
	}

	if (zonemd == NULL || zonemd->count != 1 || knot_zonemd_algorithm(zonemd->rdata) != alg) {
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

int zone_contents_digest_verify(const zone_contents_t *contents, bool ignore_dnssec)
{
	if (contents == NULL) {
		return KNOT_EEMPTYZONE;
	}

	knot_rdataset_t *zonemd = node_rdataset(contents->apex, KNOT_RRTYPE_ZONEMD);
	if (zonemd == NULL) {
		return KNOT_ENOENT;
	}

	uint32_t soa_serial = zone_contents_serial(contents);

	knot_rdata_t *rr = zonemd->rdata, *supported = NULL;
	for (int i = 0; i < zonemd->count; i++) {
		if (knot_zonemd_scheme(rr) == KNOT_ZONEMD_SCHEME_SIMPLE &&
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

	int ret = supported == NULL ? KNOT_ENOTSUP : verify_zonemd(supported, contents, ignore_dnssec, &duration, meminfo);
	log_zone_debug(contents->apex->owner, "ZONEMD verified in %.02f seconds%s (%s)", duration / 1000.0, meminfo, knot_strerror(ret));
	return ret;
}

static ptrdiff_t zonemd_hash_offs(void)
{
	knot_rdata_t fake = { 0 };
	return knot_zonemd_digest(&fake) - fake.data;
}

int zone_update_add_digest(struct zone_update *update, int algorithm, bool placeholder)
{
	if (update == NULL) {
		return KNOT_EINVAL;
	}

	double duration = 0.0;
	char meminfo[256] = { 0 };

	uint8_t zero = 0, *digest = &zero;
	size_t dsize = sizeof(zero);

	knot_rrset_t exists = node_rrset(update->new_cont->apex, KNOT_RRTYPE_ZONEMD);
	if (algorithm == ZONE_DIGEST_REMOVE) {
		return zone_update_remove(update, &exists);
	}
	if (placeholder) {
		if (!knot_rrset_empty(&exists) &&
		    !check_duplicate_schalg(&exists.rrs, exists.rrs.count,
		                            KNOT_ZONEMD_SCHEME_SIMPLE, algorithm)) {
			return KNOT_EOK;
		}
	} else {
		int ret = zone_contents_digest(update->new_cont, algorithm, false, &duration, meminfo, &digest, &dsize);
		log_zone_debug(update->zone->name, "ZONEMD computed in %.02f seconds%s (%s)", duration / 1000.0, meminfo, knot_strerror(ret));
		if (ret != KNOT_EOK) {
			return ret;
		}

		ret = zone_update_remove(update, &exists);
		if (ret != KNOT_EOK && ret != KNOT_ENOENT) {
			if (digest != &zero) {
				free(digest);
			}
			return ret;
		}
	}

	knot_rrset_t soa = node_rrset(update->new_cont->apex, KNOT_RRTYPE_SOA);

	uint8_t rdata[zonemd_hash_offs() + dsize], buf[KNOT_RRSET_STATIC_BUFSIZE(sizeof(rdata))];
	wire_ctx_t wire = wire_ctx_init(rdata, sizeof(rdata));
	wire_ctx_write_u32(&wire, knot_soa_serial(soa.rrs.rdata));
	wire_ctx_write_u8(&wire, KNOT_ZONEMD_SCHEME_SIMPLE);
	wire_ctx_write_u8(&wire, algorithm);
	wire_ctx_write(&wire, digest, dsize);
	assert(wire.error == KNOT_EOK && wire_ctx_available(&wire) == 0);

	if (digest != &zero) {
		free(digest);
	}

	return zone_update_add(update, knot_rrset_static(buf, sizeof(buf), update->new_cont->apex->owner,
	                               KNOT_RRTYPE_ZONEMD, soa.ttl, rdata, sizeof(rdata), false));
}
