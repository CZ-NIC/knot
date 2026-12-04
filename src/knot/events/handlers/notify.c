/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <urcu.h>

#include "knot/common/log.h"
#include "knot/conf/conf.h"
#include "knot/query/query.h"
#include "knot/query/requestor.h"
#include "knot/server/server.h"
#include "knot/zone/zone.h"
#include "libknot/errcode.h"

enum target_filter { TARGETS_CHECK, TARGETS_KEEP, TARGETS_FULL, TARGETS_RETRY, TARGETS_OWED, TARGETS_FINISH };
enum target_mark { DROP_TARGET, KEEP_TARGET, KEEP_BY_NAME };

// Transient evidence returned by the network worker, never part of an idle zone.
knot_dynarray_declare(wire_key, uint64_t, DYNARRAY_VISIBILITY_STATIC, 4);
knot_dynarray_define(wire_key, uint64_t, DYNARRAY_VISIBILITY_STATIC);

struct target_check {
	conf_val_t *only;   //!< Reconcile just this remote when its retry returns.
	const notify_target_t *response; //!< Wire report, including the endpoint of a terminal DNS reply.
	conf_t *wire;       //!< Worker snapshot when reconciling a transport result.
	wire_key_dynarray_t *tried;   //!< Actual transport failures, including ones outside a name-only capture.
	wire_key_dynarray_t *blocked; //!< Wire programs locally blocked before a refusal in this pass.
	bool unreadable;              //!< Unknown policy: don't filter the capture or seal coverage.
	bool backoff;                 //!< A blocked program is unchanged; don't spin on its missing route.
	bool selective;     //!< Don't acquire work for idle names at the end of a selective pass.
	ssize_t first, end; //!< Range to filter in the sorted capture.
	enum target_filter filter;
	bool added;
	bool needs_retry;
	bool rebind;
	bool missing_route; //!< A still-configured name needs an attempt on its current routes.
	bool answered_here; //!< The terminal DNS response was from a surviving endpoint.
	notify_outcome_t prove; //!< Report to check when observing a changed program.
	bool covered;           //!< The actual requests suffice for that report at the live routes.
};

// A retry can adopt new settings only while the name is still a recipient.
static bool notify_has_remote(conf_t *conf, const knot_dname_t *name, const conf_val_t *remote, bool *unreadable)
{
	conf_val_t notify = conf_zone_get(conf, C_NOTIFY, name);
	conf_mix_iter_t iter;
	for (conf_mix_iter_init(conf, &notify, &iter); iter.id->code == KNOT_EOK; conf_mix_iter_next(&iter)) {
		if (iter.id->len == remote->len && memcmp(iter.id->data, remote->data, remote->len) == 0) {
			return true;
		}
	}
	*unreadable |= iter.id->code != KNOT_EOF && !conf_val_absent(iter.id->code);
	return false;
}

static int compare_remote(const void *key, const void *entry)
{
	return memcmp(key, entry, offsetof(notify_target_t, peer)); // Remote ID only.
}

static int compare_address(const void *key, const void *entry)
{
	return memcmp(key, entry, offsetof(notify_target_t, request)); // ID and endpoint.
}

static notify_target_t *find_target(notify_target_dynarray_t *targets, const notify_target_t *key,
                                    int (*compare)(const void *, const void *))
{
	return bsearch(key, notify_target_dynarray_arr(targets), targets->size, sizeof(*key), compare);
}

// An explicit failed ID owns the name even when none of its old endpoints
// survived a retry. The allocation fallback owns only captured names.
static bool failed_name(notifailed_rmt_dynarray_t *failed, uint64_t id, const notify_target_t *named)
{
	if (failed->size < 0) {
		return named != NULL;
	}
	// A reload can look up a peer while the full pass still collects failures.
	if (failed->size > 1 && !failed->sorted) {
		notifailed_rmt_dynarray_sort(failed);
	}
	return notifailed_rmt_dynarray_bsearch(failed, &id) != NULL;
}

bool zone_notify_owes_name(zone_t *zone, uint64_t id, bool unchanged)
{
	if (zone->delivery == NULL) {
		return false;
	}
	notify_target_t key = { .id = id };
	notify_target_t *named = find_target(&zone->delivery->targets, &key, compare_remote);
	if (named == NULL) {
		return failed_name(&zone->delivery->retry.failed, id, NULL);
	}
	return !unchanged && (!zone_notify_retrying(zone) || named->by_name ||
	                      named->outcome == NOTIFY_ERROR_REPLY || failed_name(&zone->delivery->retry.failed, id, named));
}

// The addresses of a named remote are contiguous. Find its strongest delivery evidence.
static notify_target_t *named_target(notify_target_dynarray_t *targets, struct target_check *check,
                                     const notify_target_t *remote)
{
	notify_target_t *named = find_target(targets, remote, compare_remote);
	if (named == NULL) {
		return NULL;
	}
	notify_target_t *arr = notify_target_dynarray_arr(targets), *p = named;
	while (p > arr && p[-1].id == remote->id) {
		p--;
	}
	ssize_t first = p - arr;
	for (; p < arr + targets->size && p->id == remote->id; p++) {
		if (p->name_reply > named->name_reply) {
			named = p;
		}
		if (named->name_reply == NOTIFY_ACCEPTED && check->only == NULL) {
			break;
		}
	}
	if (check->only != NULL) {
		check->first = first;
		check->end = p - arr;
	}
	return named;
}

// A name-only capture (including allocation fallback) needn't contain the actual
// wire endpoints. Exhaustion tried every address of that name in the worker snapshot.
static bool has_wire_request(conf_t *wire, conf_val_t *id, uint64_t request)
{
	struct notify_remote remote = notify_remote_init(wire, id);
	char *rundir;
	if (notify_rundir(wire, &rundir) != KNOT_EOK) {
		return false;
	}
	notify_target_t target;
	bool found = false;
	while (!found && notify_next_target(&remote, rundir, &target)) {
		found = target.request == request;
	}
	free(rundir);
	return found;
}

// Compare the live list in priority order. A terminal reply ends its path;
// exhaustion, unlike a reply, must account for every surviving request.
static void visit_route(notify_path_t *path, notify_outcome_t reply, bool visited)
{
	path->reply = MAX(path->reply, reply);
	path->gap |= !visited;
	path->gap_before_reply |= !visited && path->reply == NOTIFY_UNTRIED;
}

// Reconcile active work. Unlike notify_policy_capture(), this may restrict
// routes or retain an owed name. Only the unfiltered live program and exact
// request evidence, not the filtered hash, are candidates for the receipt.
static uint64_t reconcile_targets(conf_t *conf, zone_t *zone, notify_target_dynarray_t *targets,
                                  struct target_check *check)
{
	const knot_dname_t *name = zone->name;
	notifailed_rmt_dynarray_t *failures = &zone->delivery->retry.failed;
	conf_val_t notify;
	conf_mix_iter_t iter = { .id = check->only };
	if (iter.id == NULL) {
		notify = conf_zone_get(conf, C_NOTIFY, name);
		if (notify.code != KNOT_EOK) {
			check->unreadable = !conf_val_absent(notify.code);
			return 0;
		}
		conf_mix_iter_init(conf, &notify, &iter);
	}
	uint64_t hash = 0;
	char *rundir;
	if (notify_rundir(conf, &rundir) != KNOT_EOK) {
		check->unreadable = true;
		return 0;
	}
	for (; iter.id->code == KNOT_EOK; conf_mix_iter_next(&iter)) {
		struct notify_remote remote = notify_remote_init(conf, iter.id);
		if (remote.dst.code != KNOT_EOK && !conf_val_absent(remote.dst.code)) {
			check->unreadable = true;
			break;
		}
		notify_target_t *named = named_target(&zone->delivery->targets, check, &remote.key);
		bool failed = check->response == NULL && failed_name(failures, remote.key.id, named);
		bool rebind = failed || (named != NULL && named->by_name);
		bool full = check->filter == TARGETS_FULL || check->filter == TARGETS_OWED;
		uint8_t previous = named != NULL ? named->name_reply : NOTIFY_UNTRIED;
		uint8_t strongest = rebind ? NOTIFY_UNTRIED : previous;
		notify_outcome_t retained_reply = NOTIFY_UNTRIED;
		notify_path_t requests = { 0 }, endpoints = { 0 };
		notify_outcome_t outcome = named != NULL ? named->outcome : NOTIFY_UNTRIED;
		bool exhausted = outcome == NOTIFY_EXHAUSTED;
		bool partial = named != NULL && named->partial;
		bool known = false, missing = false, matched = false, responder = false;
		bool checked_member = check->only == NULL || check->filter == TARGETS_CHECK, member = true;
		SIPHASH_CTX policy = notify_hash_begin(remote.key.id), live = policy;
		bool nonempty = false;
		bool sealing = check->filter == TARGETS_FINISH && targets == NULL && remote.dst.code == KNOT_EOK;
		notify_target_t target;
		while (notify_next_target(&remote, rundir, &target)) {
			if (partial || sealing) { // Include the whole live list, even an unselected suffix.
				SipHash24_Update(&live, &target.request, sizeof(target.request));
			}
			notify_target_t *saved = find_target(&zone->delivery->targets, &target, compare_address);
			bool same = saved != NULL && saved->request == target.request;
			matched |= same;
			// Adopting changed settings needs membership. Merely checking a
			// response needs membership only if the wire route was lost.
			if (!same && !checked_member && check->response == NULL) {
				member = notify_has_remote(conf, name, check->only, &check->unreadable);
				checked_member = true;
			}
			if (!same && !member) {
				continue;
			}
			known |= saved != NULL;
			target.responder = saved != NULL && saved->responder;
			responder |= target.responder;
			notify_outcome_t peer_reply = saved != NULL ? saved->reply : NOTIFY_UNTRIED;
			target.reply = same ? peer_reply : NOTIFY_UNTRIED;
			target.wire_reply = same ? saved->wire_reply : NOTIFY_UNTRIED;
			notify_outcome_t exact_reply = target.wire_reply;
			const notify_target_t *response = check->response;
			if (response != NULL && response->outcome >= NOTIFY_ERROR_REPLY && response->peer == target.peer) {
				check->answered_here = true;
				peer_reply = MAX(peer_reply, response->outcome);
				if (response->request == target.request) {
					exact_reply = MAX(exact_reply, response->outcome);
				}
			}
			target.visited = same ? saved->visited : (check->tried != NULL &&
			                 wire_key_dynarray_bsearch(check->tried, &target.request) != NULL);
			if (!target.visited && exhausted && !partial && named->name_only &&
			    check->tried == NULL && check->wire != NULL) {
				target.visited = has_wire_request(check->wire, iter.id, target.request);
			}
			visit_route(&requests, exact_reply, target.visited);
			notify_outcome_t reached = MAX(target.reply, requests.reply);
			retained_reply = MAX(retained_reply, reached);
			visit_route(&endpoints, peer_reply, target.visited);
			bool eligible = rebind || same;
			target.outcome = check->filter == TARGETS_FINISH ? NOTIFY_UNTRIED : outcome;
			target.partial = partial;
			target.name_reply = MAX(strongest, target.reply);
			// Delivery can end at a retained endpoint. Receipt proof uses the
			// stricter requests path, even for a retry that adopted new settings.
			missing |= !eligible && retained_reply == NOTIFY_UNTRIED;
			check->rebind |= rebind && saved == NULL;
			if (check->filter != TARGETS_CHECK) {
				if (!eligible && (saved == NULL || full)) {
					continue;
				}
				target.by_name = check->filter == TARGETS_RETRY && failed;
				if (!rebind) {
					target.request = saved->request;
				}
				if (targets == NULL) {
					// Preserve the name even if re-capture runs out of memory.
					notify_target_t *keep = saved != NULL ? saved : named;
					if (keep != NULL) {
						keep->mark = target.by_name ? KEEP_BY_NAME : KEEP_TARGET;
					} // Otherwise the explicit failed ID itself permits a rebind.
					if (saved != NULL) {
						saved->request = target.request;
						saved->visited = target.visited;
						saved->reply = target.reply;
						saved->wire_reply = target.wire_reply;
						saved->name_reply = target.name_reply;
					}
				}
			}
			if (targets != NULL && notify_target_dynarray_add(targets, &target) == NULL) {
				goto done; // The caller checks the array for allocation failure.
			}
			SipHash24_Update(&policy, &target.request, sizeof(target.request));
			nonempty = true;
		}
		uint64_t program = nonempty ? SipHash24_End(&policy) : 0;
		hash += program;
		// An incomplete attempt may prove the surviving subset, or there may
		// already be an exact receipt at the wire SOA. Test the per-name proof.
		bool incomplete = partial || (failed && outcome == NOTIFY_UNTRIED && check->filter == TARGETS_FINISH && nonempty);
		uint64_t key = partial || sealing ? SipHash24_End(&live) : program;
		bool covered = (incomplete || sealing) && notify_ledger_prove(zone, zone->notify_serial,
		                                                              remote.key.id, key, &requests, sealing);
		bool proved = incomplete && covered;
		bool promoted = endpoints.reply == NOTIFY_ERROR_REPLY && endpoints.gap_before_reply && !proved;
		if (partial && promoted && check->blocked != NULL && (check->blocked->size < 0 ||
		    wire_key_dynarray_bsearch(check->blocked, &key) != NULL)) {
			check->backoff = true;
		}
		check->added |= retained_reply < strongest || (strongest != NOTIFY_ACCEPTED && missing) ||
		                (check->filter == TARGETS_CHECK && !rebind && promoted);
		uint8_t required = check->response != NULL ? check->response->outcome : previous;
		bool lost = exhausted ? requests.gap : endpoints.reply < required || promoted;
		if (incomplete) {
			lost = !proved;
		}
		if (check->response != NULL) {
			// Rebinding lets a retry send to new addresses, not settle them
			// with a terminal reply from an address that no longer belongs.
			lost |= check->selective && required >= NOTIFY_ERROR_REPLY && !check->answered_here;
			check->missing_route = lost && notify_has_remote(conf, name, iter.id, &check->unreadable);
		} else if (failed && check->filter == TARGETS_FINISH && outcome >= NOTIFY_ERROR_REPLY) {
			// The stale reply left the ID pending. If the answering address
			// returned while another name was on the wire, recheck it now.
			lost |= !responder;
			if (!lost && failures->size > 0) {
				notifailed_rmt_dynarray_remove(failures, &remote.key.id);
				failed = false;
			}
		}
		check->needs_retry |= failed && nonempty;
		bool owned = !check->selective || rebind || outcome == NOTIFY_ERROR_REPLY;
		if (check->filter == TARGETS_FINISH && (named != NULL || failed) && owned && (lost || (!partial && !exhausted && !known))) {
			// This name was already owed an attempt. A suppressed transfer
			// can cancel the full follow-up, but must keep the name eligible.
			if (!failed) {
				(void)notifailed_rmt_dynarray_add(failures, &remote.key.id);
			}
			if (!known && named != NULL) {
				named->mark = KEEP_TARGET;
			}
			check->missing_route = check->needs_retry = true;
		}
		if (full && named != NULL && !matched) {
			named->mark = check->filter == TARGETS_OWED ? KEEP_BY_NAME : KEEP_TARGET;
			check->missing_route = true;
		}
		if (check->only != NULL) {
			check->covered = nonempty && notify_path_covers(&requests, check->prove);
			break;
		}
	}
	check->unreadable |= check->only == NULL && iter.id->code != KNOT_EOF;
done:
	free(rundir);
	return hash;
}

bool zone_notify_report_covers(zone_t *zone, conf_t *conf, conf_val_t *id, notify_outcome_t outcome)
{
	// The policy walker already established membership. Check this one name
	// as at pass completion, including settings outside a full pass's capture.
	struct target_check check = { .filter = TARGETS_CHECK, .only = id, .prove = outcome };
	reconcile_targets(conf, zone, NULL, &check);
	return check.covered && !check.unreadable;
}

bool zone_notify_targets_covered(conf_t *conf, zone_t *zone)
{
	if (zone->delivery == NULL) {
		return false; // No capture can justify skipping a delivery.
	}
	struct target_check check = { .filter = TARGETS_CHECK };
	reconcile_targets(conf, zone, NULL, &check);
	return !check.unreadable && !check.added;
}

// Intersect the capture with the worker's configuration. Only a name-scoped pass
// may rebind its eligible names to new routes.
static struct target_check retain_targets(conf_t *conf, zone_t *zone, struct target_check check)
{
	notify_target_dynarray_t *targets = &zone->delivery->targets;
	notify_target_t *arr = notify_target_dynarray_arr(targets);
	conf_val_t *only = check.only;
	check.selective = zone->delivery->retry.delivery_is_retry;
	check.end = only == NULL ? targets->size : 0;
	uint64_t hash = reconcile_targets(conf, zone, NULL, &check);
	if (check.unreadable) {
		goto incomplete;
	}
	if (check.rebind) {
		notify_target_dynarray_t rebound = { 0 };
		reconcile_targets(conf, zone, &rebound, &check);
		if (check.unreadable) {
			notify_target_dynarray_free(&rebound);
			goto incomplete;
		}
		for (ssize_t i = 0; only != NULL && i < targets->size && rebound.size >= 0; i++) {
			if (i < check.first || i >= check.end) {
				notify_target_dynarray_add(&rebound, &arr[i]);
			}
		}
		if (rebound.size >= 0) {
			notify_target_dynarray_sort_dedup(&rebound);
			notify_target_dynarray_free(targets);
			*targets = rebound;
			goto complete;
		}
	}
	// With no explicit failed IDs, the capture is the retry's name set.
	// If none are configured, retain it across completion and subsequent
	// reloads. Filter against the worker snapshot when the retry resumes.
	bool park_capture = zone->delivery->retry.failed.size < 0 && !check.needs_retry && only == NULL &&
	                    (check.filter == TARGETS_FINISH || check.filter == TARGETS_KEEP || check.filter == TARGETS_RETRY);
	ssize_t kept = check.first;
	for (ssize_t i = kept; i < check.end; i++) {
		if (arr[i].mark != DROP_TARGET || park_capture) {
			arr[i].by_name = arr[i].mark == KEEP_BY_NAME;
			arr[i].name_only = arr[i].by_name && (check.filter == TARGETS_OWED || check.rebind);
			if (check.filter == TARGETS_FINISH) {
				arr[i].outcome = NOTIFY_UNTRIED;
			}
			arr[i].mark = DROP_TARGET;
			arr[kept++] = arr[i];
		}
	}
	if (kept < check.end) {
		memmove(arr + kept, arr + check.end, (targets->size - check.end) * sizeof(*arr));
		targets->size -= check.end - kept;
	}
	if (targets->size == 0) {
		notify_target_dynarray_free(targets);
	}
complete:
	if (only == NULL) {
		zone->delivery->retry.targets_hash = hash;
	}
	return check;
incomplete:
	// The marks cover only a prefix. Keep the captured names and routes.
	for (ssize_t i = 0; i < targets->size; i++) {
		arr[i].mark = DROP_TARGET;
	}
	check.added = check.missing_route = true;
	check.needs_retry |= zone->delivery->retry.failed.size != 0;
	return check;
}

static void release_idle_reports(zone_t *zone)
{
	zone_notify_delivery_t *delivery = zone->delivery;
	// A pass without acceptance may have had to leave the receipt at the
	// previous timer's SOA. Its per-name reports are then the only proof
	// for an import at the last wire SOA. No address storage is needed.
	if (!delivery->receipt.soa.valid || delivery->receipt.soa.serial == zone->notify_serial.serial) {
		notify_program_dynarray_free(&delivery->work);
	}
}

static int check_notify_config(conf_t *conf, zone_t *zone)
{
	conf_val_t notify = conf_zone_get(conf, C_NOTIFY, zone->name);
	if (notify.code == KNOT_ENOENT || notify.code == KNOT_YP_EINVAL_ID) {
		if (zone->delivery == NULL || (zone->notify_state == NOTIFY_IDLE &&
		    zone->notify_ledger.restore != NOTIFY_RESTORE_NONE && zone->delivery->retry.failed.size == 0)) {
			// A held reply may still need its per-address proof at load.
			return KNOT_EUPTODATE;
		}
		zone_notify_retry_t *retry = &zone->delivery->retry;
		if (retry->failed.size == 0) {
			notify_target_dynarray_free(&zone->delivery->targets);
			retry->targets_hash = 0;
			if (zone->notify_state == NOTIFY_IDLE) {
				release_idle_reports(zone);
			}
		} else if (zone->notify_state == NOTIFY_IDLE) {
			// Park, don't settle. The capture distinguishes an unchanged
			// policy from one that would also require a new full delivery.
			time_t at = zone_events_schedule_notify_retry(zone, 0);
			if (at != 0) {
				retry->parked_until = at;
			}
		}
		return KNOT_EUPTODATE;
	}
	return notify.code;
}

static void clear_disabled_locked(zone_t *zone)
{
	// An active worker uses the array until it checks the live configuration at completion.
	if (zone->notify_state == NOTIFY_IDLE && (zone->delivery->targets.size != 0 || zone->delivery->retry.failed.size != 0)) {
		rcu_read_lock();
		(void)check_notify_config(conf(), zone);
		rcu_read_unlock();
	}
}

void zone_notify_configured(zone_t *zone, conf_t *conf, conf_t *previous)
{
	pthread_mutex_lock(&zone->preferred_lock);
	// Observe the policy before releasing its old capture.
	notify_ledger_configured(zone, conf, previous);
	if (zone->delivery == NULL) {
		pthread_mutex_unlock(&zone->preferred_lock);
		return;
	}
	clear_disabled_locked(zone);
	zone_notify_retry_t *retry = &zone->delivery->retry;
	if (retry->parked_until && retry->failed.size != 0) {
		conf_val_t notify = conf_zone_get(conf, C_NOTIFY, zone->name);
		conf_mix_iter_t iter;
		for (conf_mix_iter_init(conf, &notify, &iter); iter.id->code == KNOT_EOK; conf_mix_iter_next(&iter)) {
			notify_target_t key = { .id = notify_remote_id(iter.id) };
			// With no explicit IDs (allocation failure), the capture bounds the retry.
			notify_target_t *named = retry->failed.size < 0 ? find_target(&zone->delivery->targets, &key, compare_remote) : NULL;
			if (failed_name(&retry->failed, key.id, named)) {
				zone_events_schedule_notify_retry(zone, retry->parked_until);
				retry->parked_until = 0;
				break;
			}
		}
	}
	pthread_mutex_unlock(&zone->preferred_lock);
}

void zone_notify_retain_targets(conf_t *conf, zone_t *zone)
{
	uint64_t hash;
	if (zone->delivery != NULL && (zone->delivery->targets.size != 0 || zone->delivery->retry.failed.size != 0) &&
	    check_notify_config(conf, zone) == KNOT_EOK &&
	    (zone->notify_state != NOTIFY_IDLE || zone->delivery->retry.failed.size != 0) &&
	    zone_notify_targets_hash(conf, zone->name, &hash) == KNOT_EOK && zone->delivery->retry.targets_hash != hash) {
		bool queued_full = zone->notify_soa != NULL && !zone->delivery->retry.delivery_is_retry;
		retain_targets(conf, zone, (struct target_check){ .filter = queued_full ? TARGETS_FULL : TARGETS_KEEP });
	}
}

void zone_notify_release_targets(zone_t *zone)
{
	if (zone->delivery == NULL) {
		return;
	}
	zone_notify_retry_t *retry = &zone->delivery->retry;
	if (zone->notify_state == NOTIFY_IDLE && retry->failed.size == 0 &&
	    !zone->notify_ack_pending && !zone->notify_ledger.credit.valid && !zone->notify_ledger.reserved.valid &&
	    !retry->full_after_load && zone->notify_ledger.restore == NOTIFY_RESTORE_NONE) {
		release_idle_reports(zone);
		notify_target_dynarray_free(&zone->delivery->targets);
	}
}

/*!
 * \brief NOTIFY message processing data.
 */
struct notify_data {
	const knot_dname_t *zone;
	const knot_rrset_t *soa;
};

static int notify_begin(knot_layer_t *layer, void *params)
{
	layer->data = params;

	return KNOT_STATE_PRODUCE;
}

static int notify_produce(knot_layer_t *layer, knot_pkt_t *pkt)
{
	struct notify_data *data = layer->data;

	// mandatory: NOTIFY opcode, AA flag, SOA qtype
	query_init_pkt(pkt);
	knot_wire_set_opcode(pkt->wire, KNOT_OPCODE_NOTIFY);
	knot_wire_set_aa(pkt->wire);
	if (knot_pkt_put_question(pkt, data->zone, KNOT_CLASS_IN, KNOT_RRTYPE_SOA) != KNOT_EOK ||
	    (data->soa != NULL && knot_pkt_put(pkt, KNOT_COMPR_HINT_QNAME, data->soa, 0) != KNOT_EOK)) {
		return KNOT_STATE_FAIL;
	}

	return KNOT_STATE_CONSUME;
}

static int notify_consume(knot_layer_t *layer, knot_pkt_t *pkt)
{
	return KNOT_STATE_DONE;
}

static const knot_layer_api_t NOTIFY_API = {
	.begin = notify_begin,
	.produce = notify_produce,
	.consume = notify_consume,
};

#define NOTIFY_OUT_LOG(priority, zone, remote, flags, fmt, ...) \
	ns_log(priority, zone, LOG_OPERATION_NOTIFY, LOG_DIRECTION_OUT, &(remote)->addr, \
	       flags2proto(flags), ((flags) & KNOT_REQUESTOR_REUSED), (remote)->key.name, \
	       fmt, ## __VA_ARGS__)

static notify_outcome_t send_notify(zone_t *zone, const knot_rrset_t *soa, const struct notify_remote *remote,
                                    int timeout, bool retry, bool *skipped)
{
	if (remote->route_error != KNOT_EOK) {
		log_zone_warning(zone->name, "notify, outgoing, invalid socket address (%s)",
		                 knot_strerror(remote->route_error));
		*skipped = true; // Local setup failure. A later address may still work.
		return NOTIFY_UNTRIED;
	}
	const conf_remote_t *slave = &remote->addr;
	struct notify_data data = { .zone = zone->name, .soa = soa };

	knot_pkt_t *pkt = knot_pkt_new(NULL, KNOT_WIRE_MAX_PKTSIZE, NULL);
	knot_request_t *req = pkt == NULL ? NULL : knot_request_make(NULL, slave, pkt, remote->conf->notify_creds,
	                                                             &remote->edns, KNOT_REQUEST_NONE);
	if (req == NULL) {
		knot_pkt_free(pkt);
		log_zone_warning(zone->name, "notify, outgoing, failed to allocate request");
		return NOTIFY_UNTRIED;
	}

	knot_requestor_t requestor;
	knot_requestor_init(&requestor, &NOTIFY_API, &data, NULL);
	int ret = knot_requestor_exec(&requestor, req, timeout);

	const char *log_retry = retry ? "retry, " : "";

	int rcode = knot_pkt_ext_rcode(req->resp);
	if (ret == KNOT_EOK && rcode == KNOT_RCODE_NOERROR) {
		NOTIFY_OUT_LOG(LOG_INFO, zone->name, slave,
		               requestor.layer.flags,
		               "%sserial %u", log_retry, knot_soa_serial(soa->rrs.rdata));
	} else if (rcode == KNOT_RCODE_NOERROR) {
		NOTIFY_OUT_LOG(LOG_WARNING, zone->name, slave,
		               requestor.layer.flags,
		               "%sfailed (%s)", log_retry, knot_strerror(ret));
	} else {
		NOTIFY_OUT_LOG(LOG_WARNING, zone->name, slave,
		               requestor.layer.flags,
		               "%sserver responded with error '%s'",
		               log_retry, knot_pkt_ext_rcode_name(req->resp));
	}

	bool attempted = requestor.layer.flags & KNOT_REQUESTOR_ATTEMPTED;
	*skipped = !attempted && (requestor.layer.flags & KNOT_REQUESTOR_IOFAIL);
	knot_request_free(req, NULL);
	knot_requestor_clear(&requestor);

	if (ret != KNOT_EOK) {
		return attempted ? NOTIFY_EXHAUSTED : NOTIFY_UNTRIED;
	}
	return rcode == KNOT_RCODE_NOERROR ? NOTIFY_ACCEPTED : NOTIFY_ERROR_REPLY;
}

static int prepare_delivery(conf_t *conf, zone_t *zone, zone_notify_pass_t pass);

// A reload needs a full pass if the delivery it relied on failed. A pass
// requested only for new recipients can be dropped if they disappear on load.
static void schedule_reload_notify(zone_t *zone, uint32_t serial, bool check_recipients)
{
	rcu_read_lock();
	conf_val_t delay = conf_zone_get(conf(), C_NOTIFY_DELAY, zone->name);
	time_t when = time(NULL) + conf_int(&delay);
	rcu_read_unlock();
	kserial_t current = zone_current_soa(zone);
	if (!current.valid && check_recipients) {
		zone->delivery->retry.full_after_load = knot_time_min(zone->delivery->retry.full_after_load, when);
	} else if (!current.valid || current.serial == serial) {
		if (zone_notify_defer_ack(zone, serial)) {
			zone_events_schedule_now(zone, ZONE_EVENT_NOTIFY_ACK);
		}
		zone_events_schedule_notify(zone, (zone_notify_deadline_t){ when, serial, FULL_FOR_SOA });
	}
}

static void retry_unacknowledged_reload(zone_t *zone, bool reroute)
{
	uint32_t serial = zone->delivery->retry.reload_serial;
	// Check the latest acknowledgement, not just the result of this pass:
	// a different delivery can leave the saved serial intact or displace it.
	if (zone->notify_state == NOTIFY_RELOADED && !zone_notify_serial_notified(zone, serial)) {
		if (reroute && kserial_equal(zone->notify_retry_serial, (kserial_t){ serial, true })) {
			// A stale reply hasn't yet settled the retry on which this load relied.
			zone->delivery->retry.reload_waiting = true;
		} else {
			schedule_reload_notify(zone, serial, false);
		}
	}
}

static void notify_resume(zone_t *zone, uint32_t serial, bool notified)
{
	if (zone->delivery == NULL) {
		zone_events_notify_loaded(zone);
		return;
	}
	zone_notify_retry_t *retry = &zone->delivery->retry;
	if (retry->full_after_load && serial == retry->full_serial) {
		rcu_read_lock();
		bool needed = !zone_notify_targets_covered(conf(), zone);
		rcu_read_unlock();
		if (needed) {
			zone_events_schedule_notify(zone, (zone_notify_deadline_t){ retry->full_after_load, serial, FULL_FOR_SOA });
		} else if (notify_ledger_credited(zone) && zone->notify_state == NOTIFY_IDLE && retry->failed.size == 0 &&
		           !zone_events_full_notify(zone).at &&
		           kserial_equal(zone->notify_serial, (kserial_t){ serial, true })) {
			// The added recipients disappeared while unloaded. The completed
			// pass tried all surviving routes; don't strand its held acceptance.
			zone_notify_finish_ack(zone, true);
		}
	}
	retry->full_after_load = 0;
	// A dispatched retry owns its captured recipients. Its completion will
	// compare the eligible serial with the SOA current at that point.
	if (retry->failed.size != 0 && zone->notify_state == NOTIFY_IDLE) {
		if (zone->notify_retry_serial.serial == serial && (zone->notify_retry_serial.valid || notified)) {
			zone->notify_retry_serial.valid = true;
			if (notified) {
				zone->notify_serial = zone->notify_retry_serial;
			}
		} else {
			notifailed_rmt_dynarray_free(&retry->failed);
			zone_events_schedule_notify_retry(zone, 0);
		}
	}
	zone_events_notify_loaded(zone);
}

zone_contents_t *zone_publish_contents(zone_t *zone, zone_contents_t *contents, bool suppress_notify)
{
	assert(contents != NULL);
	pthread_mutex_lock(&zone->preferred_lock);
	zone_contents_t *old = zone_switch_contents(zone, contents);
	bool bootstrap = zone_contents_is_empty(old);
	uint32_t serial = zone_contents_serial(contents);
	zone->notify_ledger.reserved.valid &= zone->notify_ledger.reserved.serial == serial;
	zone->notify_ledger.uncaptured.valid &= zone->notify_ledger.uncaptured.serial == serial;
	if (zone->delivery != NULL) {
		zone->delivery->retry.reload_waiting &= zone->delivery->retry.reload_serial == serial;
	}
	// A local change invalidated this capture. Rolling back its data (with or
	// without timers) makes the pending full delivery eligible again.
	if ((zone_notify_has_full_scope(zone) || (bootstrap && zone->notify_ledger.restore != NOTIFY_RESTORE_NONE)) &&
	    kserial_equal(zone->notify_serial, (kserial_t){ serial, true }) && zone->notify_retry_serial.serial == serial) {
		zone->notify_retry_serial.valid = true;
	}
	bool notified = false;
	if (bootstrap) {
		rcu_read_lock();
		notified = zone_timers_serial_notified(rcu_dereference(zone->timers_static), serial);
		rcu_read_unlock();
		notify_ledger_loaded(zone, serial, notified);
	}
	// A reload fallback belongs to its SOA, also across live rollback or an
	// unsuppressed update. Retire it before a new change coalesces deadlines.
	zone_events_cancel_notify(zone, serial, false);
	if ((suppress_notify || bootstrap) && zone_notify_needs_full(zone, zone_events_full_notify(zone), serial) &&
	    !(notified && notify_ledger_full_covered(zone, (kserial_t){ serial, true }))) {
		// The restored marker can predate a still-owed full pass. A retry
		// advanced to this SOA has no coverage for the other recipients.
		zone_notify_defer_ack(zone, serial);
		zone_notify_finish_ack(zone, false);
	}
	// A blocked transfer can advance an eligible retry, but creates no new full delivery.
	if (suppress_notify && (bootstrap || (zone->notify_retry_serial.valid &&
	                                     zone_contents_serial(old) == zone->notify_retry_serial.serial))) {
		zone->notify_retry_serial = (kserial_t){ serial, true };
		if (zone->notify_soa != NULL && zone->delivery->retry.failed.size != 0) {
			rcu_read_lock();
			int ret = prepare_delivery(conf(), zone, NOTIFY_RETRY_ONLY);
			rcu_read_unlock();
			if (ret != KNOT_EOK) {
				// Don't send the outdated SOA if copying the new one failed.
				knot_rrset_free(zone->notify_soa, NULL);
				zone->notify_soa = NULL;
			}
		}
	}
	if (bootstrap) {
		notify_resume(zone, serial, notified);
		if (zone->notify_ledger.withdrawn.valid) {
			rcu_read_lock();
			notify_ledger_configured(zone, conf(), NULL);
			rcu_read_unlock();
		}
	}
	pthread_mutex_unlock(&zone->preferred_lock);
	return old;
}

// A suppressed transfer can advance the retry SOA, including during bootstrap,
// without requesting a full delivery of that serial.
static bool can_expand_delivery(const zone_t *zone)
{
	return zone->notify_retry_serial.serial == zone->delivery->retry.full_serial;
}

static bool full_capture(conf_t *conf, zone_t *zone, zone_notify_pass_t pass)
{
	if (pass != NOTIFY_RETRY || !can_expand_delivery(zone)) {
		return pass == NOTIFY_FULL;
	}
	// Keep the failed-name retry selective while a policy edit withholds
	// its old ACK. Completion schedules the full correction if still needed.
	if (kserial_equal(zone->notify_ledger.withdrawn, zone->notify_retry_serial)) {
		return false;
	}
	// With no independent full deadline or delay, the retry can take new recipients.
	conf_val_t delay = conf_zone_get(conf, C_NOTIFY_DELAY, zone->name);
	return conf_int(&delay) == 0 && !zone_notify_targets_covered(conf, zone);
}

static int prepare_targets(conf_t *conf, zone_t *zone, kserial_t serial, bool *owed)
{
	zone_notify_retry_t *retry = &zone->delivery->retry;
	notify_target_dynarray_t targets = { 0 };
	notify_program_dynarray_t work = { 0 };
	uint64_t hash;
	int ret = notify_policy_capture(conf, zone->name, &targets, &work, &hash);
	if (ret != KNOT_EOK) {
		return ret;
	}
	notify_target_dynarray_sort_dedup(&targets);
	bool acknowledged = retry->acknowledged && retry->targets_hash == hash;
	notify_target_dynarray_free(&zone->delivery->targets);
	zone->delivery->targets = targets;
	notifailed_rmt_dynarray_free(&retry->failed);
	*owed = !notify_ledger_open(zone, &work, serial);
	*retry = (zone_notify_retry_t){ .targets_hash = hash, .full_serial = serial.serial,
	                                .acknowledged = acknowledged };
	return KNOT_EOK;
}

static knot_rrset_t *copy_soa(const zone_contents_t *contents)
{
	knot_rrset_t soa = node_rrset(contents->apex, KNOT_RRTYPE_SOA);
	return knot_rrset_copy(&soa, NULL);
}

// Caller holds preferred_lock and an RCU read lock on the configuration and contents.
// Keep the old retry until both the SOA and recipient capture succeed.
static int prepare_delivery(conf_t *conf, zone_t *zone, zone_notify_pass_t pass)
{
	bool first = zone->delivery == NULL;
	if (first && pass != NOTIFY_FULL) {
		return KNOT_EUPTODATE; // No previous capture to retry.
	}
	const zone_contents_t *contents = rcu_dereference(zone->contents);
	if (zone_contents_is_empty(contents)) {
		return KNOT_EEMPTYZONE;
	}
	if (first) {
		zone->delivery = calloc(1, sizeof(*zone->delivery));
		if (zone->delivery == NULL) {
			return KNOT_ENOMEM;
		}
	}
	kserial_t serial = { zone_contents_serial(contents), true };
	bool retry = zone->delivery->retry.failed.size != 0 && kserial_equal(zone->notify_retry_serial, serial);
	if (pass != NOTIFY_FULL && !retry) {
		notifailed_rmt_dynarray_free(&zone->delivery->retry.failed);
		return KNOT_EUPTODATE;
	}
	bool same = zone->notify_serial.serial == serial.serial;
	bool keep_ack = same && (zone->notify_serial.valid || retry);
	knot_rrset_t *copy = copy_soa(contents);
	bool owed = false;
	int ret = copy == NULL ? KNOT_ENOMEM : KNOT_EOK;
	if (ret == KNOT_EOK && full_capture(conf, zone, pass)) {
		ret = prepare_targets(conf, zone, serial, &owed);
	}
	if (ret != KNOT_EOK) {
		knot_rrset_free(copy, NULL);
		if (first) {
			// No successful capture yet; zero is a serial, not a sentinel.
			free(zone->delivery);
			zone->delivery = NULL;
		}
		return ret;
	}
	knot_rrset_free(zone->notify_soa, NULL);
	zone->notify_soa = copy;
	zone->notify_retry_serial = serial;
	notify_ledger_capture(zone, serial, keep_ack, owed);
	return KNOT_EOK;
}

int zone_notify_prepare_locked(zone_t *zone, zone_notify_pass_t pass)
{
	rcu_read_lock();
	conf_t *current = conf();
	int ret = check_notify_config(current, zone);
	if (ret == KNOT_EOK) {
		ret = prepare_delivery(current, zone, pass);
	}
	if (ret != KNOT_EOK && ret != KNOT_EUPTODATE && ret != KNOT_EEMPTYZONE &&
	    (pass == NOTIFY_FULL || (zone->delivery != NULL && full_capture(current, zone, pass)))) {
		notify_ledger_capture_failed(zone, current, zone_current_soa(zone));
	}
	if (ret == KNOT_EOK) {
		zone_notify_retry_t *retry = &zone->delivery->retry;
		retry->delivery_is_retry = retry->failed.size != 0;
		zone->notify_state = retry->delivery_is_retry && retry->reload_waiting ? NOTIFY_RELOADED : NOTIFY_PENDING;
		retry->reload_waiting = false;
		if (retry->delivery_is_retry) {
			notify_ledger_configured(zone, current, NULL);
		}
	} else {
		if (ret == KNOT_EUPTODATE) {
			zone->notify_ledger.uncaptured.valid = false;
		}
		zone_notify_release_targets(zone);
	}
	rcu_read_unlock();
	return ret;
}

static void defer_delivery_ack(zone_t *zone, kserial_t sent, bool reroute)
{
	zone_notify_defer_ack(zone, sent.serial);
	kserial_t eligible = zone->notify_retry_serial;
	if (reroute && eligible.valid && eligible.serial != sent.serial) {
		zone_notify_defer_ack(zone, eligible.serial);
	}
}

struct attempt_report {
	notify_target_t result; // Last actual transport result, or UNTRIED if none.
	uint64_t policy, proof; // Selected program; program actually covered by the result.
	wire_key_dynarray_t tried;
	bool selected;
	bool expired;
};

// A loop position isn't evidence of transport: filtering, local setup or the
// unreachable cache may have skipped any number of requests before a reply.
static void record_delivery(notify_target_dynarray_t *targets, struct target_check *check, bool same_soa)
{
	const notify_target_t *result = check->response;
	if (named_target(targets, check, result) == NULL) {
		return;
	}
	notify_target_t *arr = notify_target_dynarray_arr(targets);
	for (ssize_t i = check->first; i < check->end; i++) {
		arr[i].outcome = result->outcome;
		arr[i].responder = false;
		arr[i].partial = result->partial;
		arr[i].visited = (same_soa && result->outcome == NOTIFY_UNTRIED && arr[i].visited) ||
		                 wire_key_dynarray_bsearch(check->tried, &arr[i].request) != NULL;
		if (!same_soa) {
			arr[i].wire_reply = arr[i].reply = arr[i].name_reply = NOTIFY_UNTRIED;
		}
	}
}

static void record_reply(notify_target_dynarray_t *targets, struct target_check *check)
{
	const notify_target_t *result = check->response;
	if (result->outcome < NOTIFY_ERROR_REPLY) {
		return;
	}
	notify_target_t *saved = find_target(targets, result, compare_address);
	if (saved != NULL && (result->by_name || saved->request == result->request)) {
		saved->responder = true;
		if (saved->request == result->request) {
			saved->wire_reply = MAX(saved->wire_reply, result->outcome);
		}
		saved->reply = MAX(saved->reply, result->outcome);
		saved->name_reply = MAX(saved->name_reply, saved->reply);
	} else if (check->missing_route) {
		// Allocation failure can leave just a placeholder for the name.
		notify_target_t *named = named_target(targets, check, result);
		if (named != NULL) {
			named->name_reply = MAX(named->name_reply, result->outcome);
		}
	}
}

// Only adopt live retry settings if the reply still covers the name. Otherwise
// keep the wire capture intact. Return whether the retry still owes this name.
static bool finish_attempt(conf_t *snapshot, zone_t *zone, conf_val_t *id, struct attempt_report *report,
                           kserial_t serial)
{
	const notify_target_t *response = &report->result;
	// A partial program can prove a subset, but must neither invent an exact
	// receipt nor displace an existing one for the selected order at this SOA.
	bool prior = response->partial && notify_ledger_prove(zone, serial, response->id, report->policy, NULL, false);
	uint64_t proof = prior ? report->policy : report->proof;
	bool same_soa = notify_ledger_attempt(zone, serial, response->id, proof, response->outcome);
	bool retry = zone->delivery->retry.delivery_is_retry;
	const zone_timers_t *timers = zone->timers_static;
	// Dirty published timers can also differ from disk after a sync-mode change.
	bool withdrawn = kserial_equal(zone->notify_ledger.withdrawn, serial);
	bool check_timer = withdrawn || zone->notify_ack_pending || (timers->flags & TIMERS_MODIFIED) ||
	                   zone_timers_serial_notified(timers, serial.serial) ||
	                   zone_timers_serial_notified(timers, zone->notify_retry_serial.serial);
	struct target_check check = { .only = id, .response = response, .selective = retry,
	                              .wire = snapshot, .prove = response->outcome, .tried = &report->tried };
	record_delivery(&zone->delivery->targets, &check, same_soa);
	if (response->outcome == NOTIFY_UNTRIED) {
		return false;
	}
	uint64_t current_policy = 0;
	bool retire = response->by_name && response->outcome >= NOTIFY_ERROR_REPLY;
	if (retire || check_timer) {
		rcu_read_lock();
		conf_t *live = conf();
		if (retry || check_timer) {
			current_policy = reconcile_targets(live, zone, NULL, &check);
			check.missing_route |= check.unreadable;
		}
		if (retire && (!retry || !check.missing_route)) {
			retain_targets(retry ? live : snapshot, zone, (struct target_check){ .filter = TARGETS_KEEP, .only = id,
			                                                                     .tried = &report->tried });
		} // An uncovered retry keeps by_name until completion checks the live routes again.
		rcu_read_unlock();
	}
	record_reply(&zone->delivery->targets, &check);
	if (check_timer && check.missing_route) {
		// Another peer can still be on the wire when a backup or crash occurs.
		kserial_t current = zone_current_soa(zone);
		if (!current.valid || kserial_equal(current, zone->notify_retry_serial)) {
			defer_delivery_ack(zone, serial, true);
			zone_notify_finish_ack(zone, false);
		}
	} else if (withdrawn && (check.covered || proof == current_policy || response->outcome == NOTIFY_EXHAUSTED ||
	                         (retry && check.answered_here))) {
		// Without a missing route, exhaustion covers a subset of actual wire
		// requests. A selective attempt can also retire its name on a terminal
		// reply from a surviving endpoint. Neither creates a new policy receipt.
		notify_ledger_settled(zone, serial, response->id);
	}
	return retry && check.missing_route;
}

// The queued user request lost both eligibility and a route. Even a matching
// durable serial doesn't cover the untried routes of its correcting pass.
static void finish_manual_capture(zone_t *zone, uint32_t serial, int ret)
{
	if (ret == KNOT_EOK) {
		zone->notify_state = NOTIFY_PENDING;
		// As at initial dispatch, coalesce automatic work but not a later user request.
		pthread_mutex_lock(&zone->events.mx);
		zone->events.notify_full.at = zone->events.notify_retry_at = 0;
		pthread_mutex_unlock(&zone->events.mx);
	} else {
		// Don't send the obsolete SOA on retry. Keep the acceptance for the
		// correcting SOA, even if expiry parks the pass before the next capture.
		knot_rrset_free(zone->notify_soa, NULL);
		zone->notify_soa = NULL;
		notify_ledger_park(zone, serial);
		zone->notify_retry_serial = (kserial_t){ serial, true };
		zone_events_schedule_notify(zone, (zone_notify_deadline_t){ time(NULL), serial, FULL_FOR_SOA });
		zone_notify_finish_ack(zone, false);
	}
}

// Don't leave a still-owed name to a serial-specific follow-up pass. A suppressed
// transfer can advance that name's SOA but cannot request a fresh full capture.
static int match_full_routes(conf_t *conf, zone_t *zone)
{
	rcu_read_lock();
	const zone_contents_t *contents = rcu_dereference(zone->contents);
	kserial_t eligible = zone->notify_retry_serial;
	bool empty = zone_contents_is_empty(contents);
	bool owed = eligible.valid && (empty || zone_contents_serial(contents) == eligible.serial);
	bool recapture = zone->notify_soa == NULL;
	struct target_check check = { .filter = owed ? TARGETS_OWED : TARGETS_FULL };
	if (!recapture) {
		check = retain_targets(conf, zone, check);
		if (check.unreadable) {
			rcu_read_unlock();
			return KNOT_ETRYAGAIN;
		}
		bool lost_routes = check.missing_route || (check.added && zone->delivery->targets.size == 0);
		recapture = zone->delivery->retry.manual && !owed && lost_routes;
	}
	if (recapture && !empty) {
		uint32_t serial = zone_contents_serial(contents);
		int ret = prepare_delivery(conf, zone, NOTIFY_FULL);
		rcu_read_unlock();
		finish_manual_capture(zone, serial, ret);
		return ret;
	}
	if (owed && check.missing_route && !empty && !can_expand_delivery(zone)) {
		knot_rrset_t *advanced = copy_soa(contents);
		if (advanced != NULL) { // Otherwise the original SOA still signals the local change.
			knot_rrset_free(zone->notify_soa, NULL);
			zone->notify_soa = advanced;
			notify_ledger_capture(zone, zone->notify_retry_serial, false, false);
		}
	}
	rcu_read_unlock();
	return KNOT_EOK;
}

// No live configuration, scheduling or timer decisions in this loop.
// The worker owns the capture until the report is consumed.
static struct attempt_report deliver_remote(conf_t *conf, zone_t *zone, const knot_rrset_t *soa,
                                            conf_val_t *id, const char *rundir, bool retry,
                                            bool by_name, bool filter, bool expired)
{
	struct notify_remote remote = notify_remote_init(conf, id);
	struct attempt_report report = { .result = remote.key, .expired = expired };
	if (remote.dst.code != KNOT_EOK && !conf_val_absent(remote.dst.code)) {
		// No wire attempt, but this selected name still needs delivery.
		report.selected = true;
		return report;
	}
	SIPHASH_CTX proof = notify_hash_begin(remote.key.id), policy;
	bool partial = false, stopped = false;
	notify_target_t target;
	while (notify_next_target(&remote, rundir, &target)) {
		if (filter && !by_name) {
			notify_target_t *saved = find_target(&zone->delivery->targets, &target, compare_address);
			if (saved == NULL || saved->request != target.request) {
				continue;
			}
		}
		if (partial) {
			SipHash24_Update(&policy, &target.request, sizeof(target.request));
		}
		if (stopped) {
			continue; // Still fingerprint the selected program, not as proof.
		}
		if (report.result.outcome < NOTIFY_ERROR_REPLY) {
			report.selected = true;
			rcu_read_lock();
			report.expired |= rcu_dereference(zone->contents) == NULL;
			rcu_read_unlock();
			if (report.expired) {
				break;
			}
			bool skipped = false;
			target.outcome = send_notify(zone, soa, &remote, conf->cache.srv_tcp_remote_io_timeout, retry, &skipped);
			if (target.outcome == NOTIFY_UNTRIED) {
				if (!partial) { // Split the keys at the first hole.
					policy = proof;
					SipHash24_Update(&policy, &target.request, sizeof(target.request));
					partial = true;
				}
				stopped = !skipped; // Unbuilt query: stop. Local I/O setup: allow fallback.
				continue;
			}
			report.result = target;
			if (target.outcome == NOTIFY_EXHAUSTED && report.tried.size >= 0 &&
			    wire_key_dynarray_add(&report.tried, &target.request) == NULL) {
				// The exact program key still works. Don't invent individual
				// visits for a changed order, or prevent a fallback answering.
				log_zone_warning(zone->name, "notify, outgoing, failed to record address path");
			}
		}
		// Actually tried, or behind a terminal reply: part of the covered program.
		SipHash24_Update(&proof, &target.request, sizeof(target.request));
	}
	wire_key_dynarray_sort(&report.tried);
	report.proof = SipHash24_End(&proof);
	report.policy = partial ? SipHash24_End(&policy) : report.proof;
	report.result.partial = (partial || report.tried.size < 0) &&
	                        (report.result.outcome == NOTIFY_EXHAUSTED || report.result.outcome == NOTIFY_ERROR_REPLY);
	if (!report.result.partial) {
		report.proof = report.policy; // In particular, acceptance settles the named remote.
	}
	report.result.by_name = by_name;
	return report;
}

// Apply one report under the publication lock. Expiry parks outstanding names:
// it is neither a refusal nor proof that the worker ran through their addresses.
static bool apply_report(conf_t *snapshot, zone_t *zone, conf_val_t *id, kserial_t serial,
                         struct attempt_report *report, bool selective)
{
	if (!report->selected) {
		return false;
	}
	bool still_owed = !report->expired && finish_attempt(snapshot, zone, id, report, serial);
	notifailed_rmt_dynarray_t *failed = &zone->delivery->retry.failed;
	bool replied = report->result.outcome >= NOTIFY_ERROR_REPLY;
	if (replied && !still_owed) {
		if (failed->size > 0) {
			notifailed_rmt_dynarray_remove(failed, &report->result.id);
		}
	} else if (!selective) {
		// A failed grow retries all captured names, not all configured names.
		(void)notifailed_rmt_dynarray_add(failed, &report->result.id);
	}
	return !replied; // A stale reply needs a new route, not transport backoff.
}

// The worker holds preferred_lock while publishing the pass and scheduling remaining work.
static int finish_delivery(conf_t *snapshot, zone_t *zone, const knot_rrset_t *soa,
                           const struct target_check *check, bool failed, bool expired)
{
	zone_notify_retry_t *retry = &zone->delivery->retry;
	kserial_t serial = { knot_soa_serial(soa->rrs.rdata), true };
	failed |= check->backoff;
	bool full_allowed = can_expand_delivery(zone);
	bool needs_full = full_allowed && check->added;
	zone_notify_deadline_t full = zone_events_full_notify(zone);
	bool full_pending = full.at != 0;
	// State describes what a reload is waiting for, not which SOA is
	// loaded. In particular a restore can leave a full delivery pending.
	kserial_t current = zone_current_soa(zone);
	if (current.valid && current.serial == zone->notify_retry_serial.serial && !full_pending && retry->failed.size != 0) {
		zone->notify_retry_serial.valid = true;
	}
	bool superseded = current.valid && !kserial_equal(current, zone->notify_retry_serial);
	bool reroute = check->missing_route && !superseded;
	// Even if the retry was superseded or a transfer suppressed a follow-up,
	// a cold start can load the wire SOA again. Check the scope of that pass.
	bool check_full = zone_notify_has_full_scope(zone) || full_allowed || full_pending;
	bool uncovered = check->missing_route || (check->added && check_full) ||
	                 (retry->delivery_is_retry && zone_notify_needs_full(zone, full, serial.serial) &&
	                  (!current.valid || kserial_equal(serial, current)));
	if (uncovered) {
		defer_delivery_ack(zone, serial, reroute);
	}
	bool has_capture = zone->delivery->targets.size > 0;
	bool failed_names = retry->failed.size > 0 || (retry->failed.size < 0 && has_capture);
	bool needs_retry = check->needs_retry || (!current.valid && retry->failed.size > 0 && has_capture);
	retry_unacknowledged_reload(zone, reroute);
	if (needs_full && (!current.valid || !full_pending)) {
		schedule_reload_notify(zone, retry->full_serial, true);
	}
	int persisted = notify_ledger_finish_pass(zone, !expired && !uncovered);
	if (!superseded && (needs_retry || failed_names)) {
		time_t at;
		if (reroute && !failed) {
			// No transport failure to back off from. Mirror a compensating full
			// deadline so a later suppressed transfer cannot cancel the owed name.
			time_t deadline = needs_full ? zone_events_full_notify(zone).at : 0;
			at = deadline ? deadline : time(NULL) + 1;
		} else {
			uint32_t retry_in = knot_soa_retry(soa->rrs.rdata);
			conf_val_t val = conf_zone_get(snapshot, C_RETRY_MIN_INTERVAL, zone->name);
			retry_in = MAX(retry_in, conf_int(&val));
			val = conf_zone_get(snapshot, C_RETRY_MAX_INTERVAL, zone->name);
			at = time(NULL) + MIN(retry_in, conf_int(&val));
		}
		// No configured route remains for these IDs. Don't poll an empty
		// group, but don't discard its debt just because another peer settled.
		retry->parked_until = needs_retry ? 0 : at;
		if (needs_retry) {
			zone_events_schedule_notify_retry(zone, at);
		}
	} else {
		notifailed_rmt_dynarray_free(&retry->failed);
		if (superseded || !retry->acknowledged) {
			zone->notify_serial.valid = false;
		} else if (zone->notify_serial.valid && full_allowed && (retry->delivery_is_retry || full_pending) &&
		           zone->notify_serial.serial == zone->notify_retry_serial.serial && !check->added) {
			zone_events_cancel_notify(zone, zone->notify_serial.serial, true);
		}
	}
	zone->notify_state = NOTIFY_IDLE;
	if (retry->parked_until) {
		clear_disabled_locked(zone);
	}
	zone_notify_release_targets(zone);
	return failed ? KNOT_ERROR : persisted;
}

int event_notify(conf_t *snapshot, zone_t *zone, zone_evflag_t flags)
{
	assert(zone);

	uint64_t targets_hash;
	if (zone_notify_targets_hash(snapshot, zone->name, &targets_hash) != KNOT_EOK) {
		return KNOT_ETRYAGAIN;
	}
	pthread_mutex_lock(&zone->preferred_lock);
	bool retry = zone->delivery->retry.delivery_is_retry;
	bool changed = zone->delivery->retry.targets_hash != targets_hash;
	bool refresh_full = zone->notify_soa != NULL ? !retry && changed : zone->delivery->retry.manual;
	if (refresh_full && match_full_routes(snapshot, zone) != KNOT_EOK) {
		pthread_mutex_unlock(&zone->preferred_lock);
		return KNOT_ETRYAGAIN; // The task still owns the user request and any blocking caller.
	}
	if (zone->notify_soa == NULL) {
		// A manual recapture has a full deadline to resume on load. A failed
		// selective capture must instead give its recipients back to the retry.
		if (!refresh_full) {
			retry_unacknowledged_reload(zone, false);
			zone_events_schedule_notify_retry(zone, time(NULL) + 1);
		}
		zone->notify_state = NOTIFY_IDLE;
		clear_disabled_locked(zone);
		pthread_mutex_unlock(&zone->preferred_lock);
		return refresh_full ? KNOT_EEMPTYZONE : KNOT_ENOMEM;
	}

	// Both failures and acknowledgements stay visible to a concurrent reload.
	notifailed_rmt_dynarray_t *failed_targets = &zone->delivery->retry.failed;
	bool selective = failed_targets->size > 0;
	char *rundir;
	if (notify_rundir(snapshot, &rundir) != KNOT_EOK) {
		pthread_mutex_unlock(&zone->preferred_lock);
		return KNOT_ETRYAGAIN;
	}
	if (retry) {
		struct target_check check = retain_targets(snapshot, zone, (struct target_check){ .filter = TARGETS_RETRY });
		if (check.unreadable) {
			free(rundir);
			pthread_mutex_unlock(&zone->preferred_lock);
			return KNOT_ETRYAGAIN;
		}
		if (failed_targets->size < 0 && check.needs_retry) {
			// Captured peers are runnable. Collect their failures afresh.
			notifailed_rmt_dynarray_free(failed_targets);
		}
	}
	knot_rrset_t *soa_cpy = zone->notify_soa;
	zone->notify_soa = NULL;
	kserial_t serial = { knot_soa_serial(soa_cpy->rrs.rdata), true };

	// Intersect the dispatch-time recipients with the worker's configuration.
	bool failed = false;
	bool expired = false;
	wire_key_dynarray_t blocked = { 0 };

	// Release preferred_lock during network I/O and reacquire it to publish each result.
	conf_val_t notify = conf_zone_get(snapshot, C_NOTIFY, zone->name);
	conf_mix_iter_t iter;
	for (conf_mix_iter_init(snapshot, &notify, &iter); iter.id->code == KNOT_EOK; conf_mix_iter_next(&iter)) {
		bool by_name = retry;
		if (retry || changed) {
			notify_target_t key = { .id = notify_remote_id(iter.id) };
			notify_target_t *named = find_target(&zone->delivery->targets, &key, compare_remote);
			if (selective ? !failed_name(failed_targets, key.id, named) : named == NULL) {
				continue;
			}
			by_name |= named != NULL && named->by_name;
		}
		pthread_mutex_unlock(&zone->preferred_lock);

		struct attempt_report report = deliver_remote(snapshot, zone, soa_cpy, iter.id, rundir,
		                                              retry, by_name, changed, expired);
		pthread_mutex_lock(&zone->preferred_lock);
		expired = report.expired;
		if (report.result.partial && report.result.outcome == NOTIFY_ERROR_REPLY) {
			(void)wire_key_dynarray_add(&blocked, &report.policy);
		}
		failed |= apply_report(snapshot, zone, iter.id, serial, &report, selective);
		wire_key_dynarray_free(&report.tried);
	}

	free(rundir);
	// Recheck coverage before making the reply visible to any timer writer.
	notifailed_rmt_dynarray_sort_dedup(failed_targets);
	wire_key_dynarray_sort(&blocked);
	rcu_read_lock();
	struct target_check check = retain_targets(conf(), zone, (struct target_check){ .filter = TARGETS_FINISH,
	                                                                                .wire = snapshot, .blocked = &blocked });
	rcu_read_unlock();
	wire_key_dynarray_free(&blocked);
	if (iter.id->code != KNOT_EOF && !conf_val_absent(iter.id->code)) {
		check.added = check.missing_route = true;
		check.needs_retry |= failed_targets->size != 0;
	}
	int ret = finish_delivery(snapshot, zone, soa_cpy, &check, failed, expired);
	pthread_mutex_unlock(&zone->preferred_lock);
	knot_rrset_free(soa_cpy, NULL);

	return ret;
}

int event_notify_ack(conf_t *snapshot, zone_t *zone, zone_evflag_t flags)
{
	// Only merge the ledger's patch. Replanning from a timer write can turn
	// a covered name (or a selective retry) back into an independent full pass.
	return zone_timers_commit(zone, true);
}

void zone_notify_sync(zone_t *zone)
{
	// Zone workers have stopped. Publish a reply that arrived during the drain.
	if ((zone->notify_ack_pending || zone_events_get_time(zone, ZONE_EVENT_NOTIFY_ACK) > 0) &&
	    zone_timers_begin(zone) == KNOT_EOK) {
		int ret = zone_timers_commit(zone, true);
		zone_events_schedule_at(zone, ZONE_EVENT_NOTIFY_ACK, ret == KNOT_EOK ? (time_t)0 : time(NULL) + 1);
	}
}
