/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <stdlib.h>
#include <urcu.h>

#include "knot/zone/zone.h"

knot_dynarray_define(notify_program, notify_program_t, DYNARRAY_VISIBILITY_NORMAL);

knot_dynarray_declare(policy_key, uint64_t, DYNARRAY_VISIBILITY_STATIC, 8);
knot_dynarray_define(policy_key, uint64_t, DYNARRAY_VISIBILITY_STATIC);

struct notify_inherited {
	kserial_t ack;
	bool withheld;
	policy_key_dynarray_t keys;
};

static void forget_inherited(notify_ledger_t *ledger)
{
	if (ledger->inherited != NULL) {
		policy_key_dynarray_free(&ledger->inherited->keys);
		free(ledger->inherited);
		ledger->inherited = NULL;
	}
}

// Starting a pass consumes inherited policy evidence at its own SOA only.
// A refusal at another SOA cannot replace the recoverable timer.
static void forget_captured_inherited(notify_ledger_t *ledger, kserial_t soa)
{
	if (ledger->inherited != NULL && kserial_equal(ledger->inherited->ack, soa)) {
		forget_inherited(ledger);
	}
}

static void notify_receipt_clear(notify_receipt_t *receipt)
{
	if (receipt->count > ARRAY_SIZE(receipt->small)) {
		free(receipt->keys);
	}
	*receipt = (notify_receipt_t){ 0 };
}

void zone_notify_clear(zone_t *zone)
{
	zone_notify_delivery_t *delivery = zone->delivery;
	if (delivery != NULL) {
		notify_receipt_clear(&delivery->receipt);
		notify_program_dynarray_free(&delivery->work);
		notifailed_rmt_dynarray_free(&delivery->retry.failed);
		notify_target_dynarray_free(&delivery->targets);
		free(delivery);
		zone->delivery = NULL;
	}
	forget_inherited(&zone->notify_ledger);
	zone->notify_ledger = (notify_ledger_t){ 0 };
}

static int compare_key(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(uint64_t));
}

static bool contains(const notify_receipt_t *receipt, uint64_t policy)
{
	const uint64_t *keys = receipt->count <= ARRAY_SIZE(receipt->small) ? receipt->small : receipt->keys;
	return bsearch(&policy, keys, receipt->count, sizeof(*keys), compare_key) != NULL;
}

bool notify_ledger_open(zone_t *zone, notify_program_dynarray_t *work, kserial_t soa)
{
	zone_notify_delivery_t *ledger = zone->delivery;
	notify_program_dynarray_sort_dedup(work);
	notify_program_dynarray_free(&ledger->work);
	ledger->work = *work;
	*work = (notify_program_dynarray_t){ 0 };
	bool same = kserial_equal(ledger->receipt.soa, soa);
	size_t missing = 0;
	knot_dynarray_foreach(notify_program, notify_program_t, p, ledger->work) {
		p->receipt_policy = p->policy;
		p->waiting = !same || !contains(&ledger->receipt, p->policy);
		missing += p->waiting;
	}
	zone->notify_ledger.outstanding = missing;
	return same && missing == 0;
}

static notify_program_t *work_entry(zone_notify_delivery_t *ledger, uint64_t id)
{
	if (ledger == NULL) {
		return NULL;
	}
	return bsearch(&id, notify_program_dynarray_arr(&ledger->work), ledger->work.size,
	               sizeof(notify_program_t), compare_key); // id is the first field.
}

static bool reported_at(const notify_program_t *p, kserial_t soa)
{
	return p->outcome != NOTIFY_UNTRIED && p->serial == soa.serial;
}

bool notify_path_covers(const notify_path_t *path, notify_outcome_t report)
{
	if (path == NULL) {
		return false;
	}
	switch (report) {
	case NOTIFY_ACCEPTED:    return path->reply == NOTIFY_ACCEPTED;
	case NOTIFY_ERROR_REPLY: return path->reply == NOTIFY_ACCEPTED ||
	                                (path->reply == NOTIFY_ERROR_REPLY && !path->gap_before_reply);
	case NOTIFY_EXHAUSTED:   return !path->gap;
	default:                 return false;
	}
}

static bool exact_report(const notify_program_t *p, uint64_t policy)
{
	return p->policy == policy || (p->proves_receipt && p->receipt_policy == policy);
}

// Only a report at this SOA or an existing receipt can supply a key for the
// next receipt. In particular, the live list is not proof of its own coverage.
static bool covered_program(notify_program_t *p, uint64_t policy, bool report, bool receipt, bool sealing)
{
	if (sealing && p != NULL && (report || receipt)) {
		p->proves_receipt = report || (p->receipt_policy == policy && p->proves_receipt);
		p->receipt_policy = policy;
	}
	return report || receipt;
}

bool notify_ledger_prove(zone_t *zone, kserial_t soa, uint64_t id, uint64_t policy,
                         const notify_path_t *path, bool sealing)
{
	zone_notify_delivery_t *ledger = zone->delivery;
	notify_program_t *p = work_entry(ledger, id);
	bool report = soa.valid && p != NULL && reported_at(p, soa) &&
	              (exact_report(p, policy) || notify_path_covers(path, p->outcome));
	bool receipt = !report && ledger != NULL && kserial_equal(ledger->receipt.soa, soa) &&
	               contains(&ledger->receipt, policy);
	return covered_program(p, policy, report, receipt, sealing);
}

static void hold_credit(zone_t *zone, kserial_t ack)
{
	if (zone->delivery != NULL && zone->notify_serial.serial == ack.serial) {
		zone->notify_ledger.credit = ack;
		zone->delivery->retry.acknowledged = true;
	} else {
		zone->notify_ledger.reserved = ack;
	}
}

bool notify_ledger_attempt(zone_t *zone, kserial_t wire, uint64_t id, uint64_t policy, notify_outcome_t outcome)
{
	assert(wire.valid);
	notify_program_t *p = work_entry(zone->delivery, id);
	bool same_soa = p != NULL && reported_at(p, wire);
	if (outcome == NOTIFY_UNTRIED) {
		return same_soa;
	}
	if (p != NULL) {
		p->receipt_policy = p->policy = policy;
		p->proves_receipt = false;
		p->serial = wire.serial;
		p->outcome = outcome;
	}
	// A fresh reply after a timer purge still counts if its SOA is current.
	if (outcome == NOTIFY_ACCEPTED && (kserial_equal(zone->notify_serial, wire) ||
	    (kserial_equal(zone->notify_retry_serial, wire) && kserial_equal(wire, zone_current_soa(zone))))) {
		zone->notify_serial = wire;
		hold_credit(zone, wire);
	}
	return same_soa;
}

enum proof_scope {
	FULL_RECEIPT,      // No usable capture (e.g. after an allocation failure).
	FULL_ATTEMPTS,     // The receipt plus reports on the current full delivery.
	OWED_ATTEMPTS,     // A retry advanced by a suppressed transfer owns only its names.
	CHANGED_OWED_NAMES // Only changes to names owned by a selective delivery matter.
};

struct proof {
	zone_t *zone;
	conf_t *conf;
	kserial_t soa;
	enum proof_scope scope;
	bool mark_missing; // A withdrawal counts every missing name. A coverage check stops at the first.
};

static bool visit_program(const notify_program_t *requested, conf_val_t *id, void *ctx)
{
	struct proof *proof = ctx;
	notify_ledger_t *ledger = &proof->zone->notify_ledger;
	zone_notify_delivery_t *delivery = proof->zone->delivery;
	bool receipt = delivery != NULL && kserial_equal(delivery->receipt.soa, proof->soa) &&
	               contains(&delivery->receipt, requested->policy);
	if (receipt && proof->mark_missing) {
		return true;
	}
	notify_program_t *p = work_entry(delivery, requested->id);
	// While the capture exists we also know the individual requests at this
	// SOA. A pruned program need not match the hash of the whole wire list.
	bool report = proof->scope != FULL_RECEIPT && p != NULL && reported_at(p, proof->soa) &&
	              (exact_report(p, requested->policy) ||
	               (!receipt && zone_notify_report_covers(proof->zone, proof->conf, id, p->outcome)));
	if (covered_program(p, requested->policy, report, receipt, !proof->mark_missing)) {
		return true;
	}
	if (proof->scope == CHANGED_OWED_NAMES || proof->scope == OWED_ATTEMPTS) {
		// An unchanged plan can leave an existing timer alone. It is not a
		// wire attempt and cannot release held credit. Neither kind of check
		// acquires an unrelated recipient for a selective retry.
		bool unchanged = proof->scope == CHANGED_OWED_NAMES && p != NULL && p->policy == requested->policy &&
		                 !kserial_equal(ledger->withdrawn, proof->soa);
		if (!zone_notify_owes_name(proof->zone, requested->id, unchanged)) {
			return true;
		}
	}
	if (!proof->mark_missing) {
		return false;
	}
	if (p == NULL || !p->waiting) {
		ledger->outstanding++;
	}
	if (p != NULL) {
		p->waiting = true;
	}
	return true;
}

static uint64_t receipt_key(const notify_program_t *p, const notify_receipt_t *previous, kserial_t soa)
{
	if (p->receipt_policy != p->policy && ((reported_at(p, soa) && p->proves_receipt) ||
	    (kserial_equal(previous->soa, soa) && contains(previous, p->receipt_policy)))) {
		return p->receipt_policy;
	}
	return p->policy;
}

static void notify_ledger_seal(zone_notify_delivery_t *ledger, kserial_t soa)
{
	size_t n = 0;
	bool same = kserial_equal(ledger->receipt.soa, soa), added = false;
	knot_dynarray_foreach(notify_program, notify_program_t, p, ledger->work) {
		uint64_t key = receipt_key(p, &ledger->receipt, soa);
		bool previous = same && contains(&ledger->receipt, key);
		bool attempted = reported_at(p, soa);
		added |= attempted && !previous;
		n += attempted || previous;
	}
	if (!added) { // In particular, don't shrink the receipt on a pure prune.
		return;
	}

	notify_receipt_t next = { .soa = soa, .count = n };
	uint64_t *keys = next.small;
	if (n > ARRAY_SIZE(next.small)) {
		next.keys = calloc(n, sizeof(*keys));
		if (next.keys == NULL) {
			return; // No proof for this scope. Never turn allocation failure into coverage.
		}
		keys = next.keys;
	}
	size_t i = 0;
	knot_dynarray_foreach(notify_program, notify_program_t, p, ledger->work) {
		uint64_t key = receipt_key(p, &ledger->receipt, soa);
		if (reported_at(p, soa) || (same && contains(&ledger->receipt, key))) {
			keys[i++] = key;
		}
	}
	qsort(keys, n, sizeof(*keys), compare_key);
	notify_receipt_clear(&ledger->receipt);
	ledger->receipt = next;
}

// The timer stores one accepted serial, not a delivery journal. Work and
// acceptance therefore have separate lifetimes:
//
// capture : receipt covers each named program -> leave timer alone;
//           otherwise hold its credit, expose no matching timer.
// attempt : a DNS success grants credit; refusal/exhaustion only record work.
// config  : changing an outstanding plan can withdraw an *old* timer. Tag
//           the missing names; as reports settle them (or the edit reverts),
//           that timer may be restored. No prior timer, no early publication.
// finish  : turn fresh credit into a timer patch only after every owed attempt.
// restore : an imported timer is credit, never an attempt. While its SOA is
//           unknown even a completed pass has to wait for publication.
//
// A selective retry can have a different eligible SOA than its wire SOA.
// Never let a stale reply consume credit reserved for the correcting pass.

static kserial_t timer_ack(const zone_t *zone, const zone_timers_t *timers)
{
	if (zone->notify_ack_pending &&
	    (zone->notify_ack.valid || zone->notify_ack.serial == timers->last_notified_serial)) {
		return zone->notify_ack;
	}
	return (kserial_t){ timers->last_notified_serial, timers->flags & LAST_NOTIFIED_SERIAL_VALID };
}

static void set_timer_ack(zone_t *zone, kserial_t ack)
{
	zone->notify_ack = ack;
	zone->notify_ack_pending = true;
}

void notify_ledger_apply(const zone_t *zone, zone_timers_t *timers)
{
	if (zone->notify_ack_pending) {
		kserial_t ack = timer_ack(zone, timers);
		timers->control_dirty = true;
		timers->last_notified_serial = ack.serial;
		timers->flags &= ~LAST_NOTIFIED_SERIAL_VALID;
		timers->flags |= TIMERS_MODIFIED | (ack.valid ? LAST_NOTIFIED_SERIAL_VALID : 0);
	}
}

bool notify_ledger_credited(const zone_t *zone)
{
	return zone->notify_ledger.credit.valid && zone->notify_ledger.credit.serial == zone->notify_serial.serial;
}

bool zone_notify_serial_notified(const zone_t *zone, uint32_t serial)
{
	kserial_t ack = zone->notify_ledger.credit;
	if (!ack.valid || zone->notify_ledger.restore != NOTIFY_RESTORE_NONE) {
		ack = timer_ack(zone, zone->timers_static);
	}
	return kserial_equal(ack, (kserial_t){ serial, true });
}

bool zone_notify_defer_ack(zone_t *zone, uint32_t serial)
{
	kserial_t soa = { serial, true };
	if (zone->delivery != NULL && zone->notify_serial.serial == serial) {
		zone->notify_ledger.owed = soa;
	}
	if (!kserial_equal(timer_ack(zone, zone->timers_static), soa)) {
		return false;
	}
	hold_credit(zone, soa);
	set_timer_ack(zone, (kserial_t){ serial, false });
	return true;
}

int zone_notify_finish_ack(zone_t *zone, bool complete)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	kserial_t soa = zone->notify_serial;
	bool publish = complete && kserial_equal(ledger->credit, soa);
	if (complete) {
		ledger->owed.valid = ledger->withdrawn.valid = false;
	}
	if (publish) {
		forget_inherited(ledger);
		ledger->credit.valid = false;
		if (ledger->restore == NOTIFY_RESTORE_NONE) {
			set_timer_ack(zone, soa);
		} else {
			ledger->restore = NOTIFY_RESTORE_ACK;
			publish = false;
		}
	}
	int ret = zone_timers_flush_notify(zone, complete, publish);
	if (ret != KNOT_EOK || zone->notify_ack_pending) {
		zone_events_schedule_now(zone, ZONE_EVENT_NOTIFY_ACK);
	}
	return ret;
}

int notify_ledger_finish_pass(zone_t *zone, bool complete)
{
	// Receipt and timer have distinct conditions. Even an incomplete pass
	// can prove attempts for a later subset. Missing names never enter it.
	kserial_t wire = zone->notify_serial;
	notify_ledger_t *ledger = &zone->notify_ledger;
	kserial_t prior = zone->delivery->receipt.soa;
	bool replaces = complete && kserial_equal(ledger->credit, wire) && ledger->restore == NOTIFY_RESTORE_NONE;
	bool protect = kserial_equal(prior, ledger->reserved) ||
	               (!replaces && kserial_equal(prior, timer_ack(zone, zone->timers_static)));
	if (wire.valid && (!protect || kserial_equal(prior, wire))) {
		notify_ledger_seal(zone->delivery, wire);
	}
	return zone_notify_finish_ack(zone, complete);
}

void notify_ledger_capture(zone_t *zone, kserial_t serial, bool keep_credit, bool owed)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	forget_captured_inherited(ledger, serial);
	zone->notify_serial = serial;
	ledger->uncaptured.valid = false;
	ledger->owed.valid &= ledger->owed.serial == serial.serial;
	ledger->credit.valid &= keep_credit && ledger->credit.serial == serial.serial;
	zone->delivery->retry.acknowledged &= keep_credit;
	if (kserial_equal(ledger->reserved, serial)) {
		ledger->owed = serial;
		hold_credit(zone, serial);
	}
	ledger->reserved.valid = false;
	if (!kserial_equal(ledger->withdrawn, serial)) {
		ledger->withdrawn.valid = false;
	}
	if (owed) {
		if (kserial_equal(zone->delivery->receipt.soa, serial) && kserial_equal(timer_ack(zone, zone->timers_static), serial)) {
			ledger->withdrawn = serial; // open() tagged the unproven names.
		}
		zone_notify_defer_ack(zone, serial.serial);
		zone_notify_finish_ack(zone, false);
	}
}

static void reserve_credit(zone_t *zone, kserial_t soa)
{
	if (kserial_equal(zone->notify_ledger.credit, soa)) {
		zone->notify_ledger.reserved = zone->notify_ledger.credit;
		zone->notify_ledger.credit.valid = false;
	}
}

void notify_ledger_park(zone_t *zone, uint32_t serial)
{
	zone_notify_defer_ack(zone, serial);
	reserve_credit(zone, (kserial_t){ serial, true });
}

// This is a patch for the *old* advertised serial, not publication of a
// fresh reply. The config walk marks missing names; each report settles at most one.
static void restore_withdrawn(zone_t *zone, bool checked_full_policy)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	kserial_t old = ledger->withdrawn;
	if (!old.valid || ledger->outstanding != 0 || timer_ack(zone, zone->timers_static).valid) {
		return;
	}
	zone_notify_deadline_t full = zone_events_full_notify(zone);
	bool rollback = checked_full_policy && full.policy == FULL_UNLESS_ROLLBACK && full.serial == old.serial;
	bool covered = (full.policy == FULL_FOR_SOA || rollback) && zone->delivery != NULL &&
	               kserial_equal(zone->delivery->receipt.soa, old);
	if (!kserial_equal(ledger->uncaptured, old) &&
	    (zone_retry(zone)->full_after_load || (zone_notify_full_applies(full, old.serial) && !covered))) {
		// The receipt can cover a reload or the rollback SOA of a local change.
		// Don't release it against an unrelated full delivery or a partial check.
		return;
	}
	if (kserial_equal(ledger->credit, old)) {
		ledger->credit.valid = false;
	} else if (kserial_equal(ledger->reserved, old)) {
		ledger->reserved.valid = false;
	} else {
		return;
	}
	ledger->withdrawn.valid = false;
	ledger->owed.valid &= ledger->owed.serial != old.serial;
	set_timer_ack(zone, old);
	zone_notify_finish_ack(zone, false);
}

void notify_ledger_settled(zone_t *zone, kserial_t serial, uint64_t id)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	if (kserial_equal(ledger->withdrawn, serial)) {
		notify_program_t *p = work_entry(zone->delivery, id);
		if (p != NULL && p->waiting) {
			p->waiting = false;
			assert(ledger->outstanding > 0);
			ledger->outstanding--;
			restore_withdrawn(zone, false);
		}
	}
}

// The pass finished with an acceptance but could not publish it. A prune can
// discharge the last hole in backoff; don't wait for another wire reply, and
// don't mistake an unchanged (but never attempted) program for coverage.
static void finish_covered_credit(zone_t *zone, conf_t *conf, kserial_t soa)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	if (zone->delivery == NULL || zone->notify_state != NOTIFY_IDLE || !kserial_equal(ledger->credit, soa) ||
	    !kserial_equal(zone->notify_serial, soa) || !kserial_equal(zone_current_soa(zone), soa) ||
	    ledger->uncaptured.valid || ledger->withdrawn.valid || zone->delivery->retry.full_after_load) {
		return;
	}
	bool full_soa = zone->delivery->retry.full_serial == soa.serial;
	zone_notify_deadline_t full = zone_events_full_notify(zone);
	if (zone_notify_full_applies(full, soa.serial) &&
	    (!full_soa || full.policy == FULL_ALWAYS || full.serial != soa.serial)) {
		return; // An independent full delivery, not the debt being pruned.
	}
	struct proof proof = { zone, conf, soa, full_soa ? FULL_ATTEMPTS : OWED_ATTEMPTS };
	if (notify_policy_all(conf, zone->name, visit_program, &proof)) {
		notify_ledger_finish_pass(zone, true);
		// The failed-name retry can outlive temporary removal (e.g. in a
		// remotes group). Re-adding its original, untried plan isn't proof.
		ledger->subset_serial = soa.serial;
		ledger->subset_valid = true;
		if (full.at && full.serial == soa.serial) {
			zone_events_cancel_notify(zone, soa.serial, true);
		}
	}
}

static void reset_waiting(zone_notify_delivery_t *delivery)
{
	if (delivery != NULL) {
		knot_dynarray_foreach(notify_program, notify_program_t, p, delivery->work) {
			p->waiting = false;
		}
	}
}

static void observe_policy(zone_t *zone, conf_t *conf, kserial_t soa, enum proof_scope scope)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	kserial_t exposed = timer_ack(zone, zone->timers_static);
	bool advertised = kserial_equal(exposed, soa);
	if (!advertised && !kserial_equal(ledger->withdrawn, soa)) {
		finish_covered_credit(zone, conf, soa);
		return;
	}
	// An already captured full pass can owe a follow-up before even its first
	// reply. Conversely, reverting the edit to a proven subset cancels that
	// reason to withhold the old acceptance. Don't publish a *new* reply early.
	ledger->outstanding = 0;
	reset_waiting(zone->delivery);
	struct proof proof = { zone, conf, soa, scope, .mark_missing = true };
	if (!notify_policy_all(conf, zone->name, visit_program, &proof)) {
		ledger->outstanding++; // Unknown policy is not evidence of delivery.
	}
	if (advertised && ledger->outstanding != 0) {
		ledger->withdrawn = soa;
		zone_notify_defer_ack(zone, soa.serial);
		zone_notify_finish_ack(zone, false);
	} else {
		restore_withdrawn(zone, scope == FULL_ATTEMPTS);
	}
}

static bool save_key(const notify_program_t *p, _unused_ conf_val_t *id, void *keys)
{
	return policy_key_dynarray_add(keys, &p->policy) != NULL;
}

static bool collect_policy(conf_t *conf, zone_t *zone, policy_key_dynarray_t *keys)
{
	bool ok = notify_policy_all(conf, zone->name, save_key, keys);
	policy_key_dynarray_sort_dedup(keys);
	return ok;
}

// A disk timer can carry across a subset of its old policy. Unlike a receipt,
// this comparison proves no actual attempt and must never credit a new pass.
static void reconcile_inherited(zone_t *zone, conf_t *conf, conf_t *previous)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	kserial_t ack = timer_ack(zone, zone->timers_static);
	struct notify_inherited baseline = { .ack = ack };
	struct notify_inherited *old = ledger->inherited;
	if (old != NULL && old->ack.serial != ack.serial) {
		forget_inherited(ledger);
		old = NULL;
	}
	bool known = old != NULL;
	if (!known) {
		if (!ack.valid || previous == NULL) {
			return;
		}
		old = &baseline;
		known = collect_policy(previous, zone, &old->keys);
	} else if (!ack.valid && (!old->withheld || zone_notify_full_applies(zone_events_full_notify(zone), ack.serial))) {
		return; // A policy comparison can't discharge an independent full pass.
	}

	policy_key_dynarray_t current = { 0 };
	bool covered = known && collect_policy(conf, zone, &current);
	if (covered) {
		knot_dynarray_foreach(policy_key, uint64_t, key, current) {
			if (policy_key_dynarray_bsearch(&old->keys, key) == NULL) {
				covered = false;
				break;
			}
		}
	}
	// While on a strict subset, even a *valid* timer covers more than the
	// current policy. Keep the baseline until the full set is back in use.
	bool retain = known && (!covered || old->keys.size != current.size);
	policy_key_dynarray_free(&current);
	if (!retain) {
		forget_inherited(ledger);
	} else if (old == &baseline && (ledger->inherited = malloc(sizeof(baseline))) != NULL) {
		*ledger->inherited = baseline;
		baseline.keys = (policy_key_dynarray_t){ 0 }; // Ownership transferred.
	}
	policy_key_dynarray_free(&baseline.keys);
	if (ledger->inherited != NULL) {
		ledger->inherited->withheld = !covered;
	}
	if (ack.valid == covered) {
		return;
	}
	ack.valid = covered;
	set_timer_ack(zone, ack);
	zone_notify_finish_ack(zone, false);
}

void notify_ledger_configured(zone_t *zone, conf_t *conf, conf_t *previous)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	kserial_t soa = zone->notify_retry_serial;
	bool active = zone->notify_state != NOTIFY_IDLE;
	if (active && !kserial_equal(soa, zone->notify_serial)) {
		// A transfer can advance the retry without changing the SOA on the
		// wire. Check the wire policy if that timer is advertised or withdrawn.
		kserial_t timer = timer_ack(zone, zone->timers_static);
		if (kserial_equal(timer.valid ? timer : ledger->withdrawn, zone->notify_serial)) {
			soa = zone->notify_serial;
		}
	}
	const zone_notify_retry_t *retry = zone_retry(zone);
	if (ledger->restore != NOTIFY_RESTORE_NONE) {
		// The held wire reply is not publishable until the SOA is known.
		// The imported timer, however, can already be recovered from disk.
		if (previous != NULL) {
			reconcile_inherited(zone, conf, previous);
		}
		return;
	}
	if (ledger->uncaptured.valid && kserial_equal(ledger->uncaptured, zone_current_soa(zone))) {
		soa = ledger->uncaptured;
		observe_policy(zone, conf, soa, FULL_RECEIPT);
	} else if (soa.valid && (active || retry->failed.size != 0 || kserial_equal(ledger->credit, soa))) {
		// Backoff limits whom we retry, not what the original full SOA's
		// timer claims. A retry advanced by a suppressed transfer, however,
		// has never owned a full pass at its new serial.
		bool all = (retry->full_serial == soa.serial && (!active || kserial_equal(zone->notify_serial, soa))) ||
		           (!active && retry->failed.size == 0);
		enum proof_scope owed = ledger->subset_valid && ledger->subset_serial == soa.serial ?
		                        OWED_ATTEMPTS : CHANGED_OWED_NAMES;
		observe_policy(zone, conf, soa, all ? FULL_ATTEMPTS : owed);
	} else {
		soa.valid = false;
	}

	// The timer that might be recovered need not belong to this delivery:
	// e.g. a refusal at 18 can leave the inherited ACK for 17 in place.
	kserial_t ack = timer_ack(zone, zone->timers_static);
	if (!ack.valid) {
		ack = ledger->withdrawn;
	}
	if (!kserial_equal(ack, soa)) {
		if (zone->delivery != NULL && (kserial_equal(ack, zone->delivery->receipt.soa) ||
		                               kserial_equal(ack, zone->notify_serial))) {
			observe_policy(zone, conf, ack, FULL_RECEIPT);
		} else {
			reconcile_inherited(zone, conf, previous);
		}
	}
}

void notify_ledger_capture_failed(zone_t *zone, conf_t *conf, kserial_t soa)
{
	// The scheduler still owns the full request; the old capture (if any)
	// isn't its scope. In particular a restore may precede the next allocation.
	forget_captured_inherited(&zone->notify_ledger, soa);
	zone->notify_ledger.uncaptured = soa;
	observe_policy(zone, conf, soa, FULL_RECEIPT);
	reserve_credit(zone, soa);
}

void notify_ledger_reset(zone_t *zone)
{
	forget_inherited(&zone->notify_ledger);
	notify_ledger_apply(zone, zone->timers);
	zone->notify_ledger.withdrawn.valid = false;
	zone->notify_ledger.credit.valid = zone->notify_ledger.reserved.valid = zone->notify_ack_pending = false;
	zone->notify_ledger.restore = zone->notify_serial.valid ? NOTIFY_RESTORE_WAIT : NOTIFY_RESTORE_NONE;
}

void notify_ledger_purge(zone_t *zone)
{
	forget_inherited(&zone->notify_ledger);
	zone->notify_serial.valid = zone->notify_ack_pending = false;
	notify_ledger_t *ledger = &zone->notify_ledger;
	ledger->credit.valid = ledger->reserved.valid = ledger->withdrawn.valid = ledger->subset_valid = false;
	if (zone->delivery == NULL) {
		return;
	}
	zone->delivery->retry.acknowledged = false;
	notify_receipt_clear(&zone->delivery->receipt);
	knot_dynarray_foreach(notify_program, notify_program_t, p, zone->delivery->work) {
		p->outcome = NOTIFY_UNTRIED;
	}
	// Keep active obligations; only a new reply may grant credit after purge.
}

void notify_ledger_loaded(zone_t *zone, uint32_t serial, bool notified)
{
	notify_ledger_t *ledger = &zone->notify_ledger;
	if (ledger->restore == NOTIFY_RESTORE_NONE) {
		return;
	}
	if (zone->notify_serial.serial != serial) {
		zone->notify_serial.valid = ledger->credit.valid = false;
		if (zone->delivery != NULL) {
			zone->delivery->retry.acknowledged = false;
		}
	} else if (ledger->restore == NOTIFY_RESTORE_ACK && zone->notify_serial.valid) {
		// Matching the restored SOA releases the hold on the reply, not on
		// its old recipient list. Check the live policy under the same lock
		// as publication, even when the backup itself contained no ACK.
		rcu_read_lock();
		conf_t *current = conf();
		struct proof proof = { zone, current, zone->notify_serial, FULL_ATTEMPTS };
		bool covered = notify_policy_all(current, zone->name, visit_program, &proof);
		time_t when = 0;
		if (!covered) {
			conf_val_t delay = conf_zone_get(current, C_NOTIFY_DELAY, zone->name);
			when = time(NULL) + conf_int(&delay);
		}
		rcu_read_unlock();
		if (covered) {
			forget_inherited(ledger);
			set_timer_ack(zone, zone->notify_serial);
			zone_events_schedule_now(zone, ZONE_EVENT_NOTIFY_ACK);
		} else {
			// Keep the acceptance for the correcting full pass, without
			// letting a matching imported timer suppress that delivery.
			ledger->credit = zone->notify_serial;
			zone_notify_defer_ack(zone, serial);
			zone_notify_finish_ack(zone, false);
			zone_events_schedule_notify(zone, (zone_notify_deadline_t){ when, serial, FULL_FOR_SOA });
		}
	} else if (!ledger->credit.valid && zone->delivery != NULL) {
		zone->delivery->retry.acknowledged &= notified;
	}
	ledger->restore = NOTIFY_RESTORE_NONE;
}

bool notify_ledger_full_covered(zone_t *zone, kserial_t soa)
{
	rcu_read_lock();
	enum proof_scope scope = kserial_equal(zone->notify_ledger.uncaptured, soa) ? FULL_RECEIPT : FULL_ATTEMPTS;
	struct proof proof = { zone, conf(), soa, scope };
	bool covered = notify_policy_all(proof.conf, zone->name, visit_program, &proof);
	rcu_read_unlock();
	return covered;
}

static bool import_owed(zone_t *zone, kserial_t imported, bool captured)
{
	const zone_notify_retry_t *retry = zone_retry(zone);
	bool active = zone->notify_state != NOTIFY_IDLE;
	bool eligible = zone->notify_retry_serial.serial == imported.serial;
	bool uncaptured = kserial_equal(zone->notify_ledger.uncaptured, imported);
	bool related = captured || (eligible && zone->notify_retry_serial.valid) || uncaptured;
	if (related && kserial_equal(zone->notify_ledger.owed, imported) &&
	    (active || (eligible && retry->failed.size != 0))) {
		return true; // Dispatch can already have taken the deadline.
	}
	bool full = zone_notify_full_applies(zone_events_full_notify(zone), imported.serial);
	bool dependent = related && retry->full_serial == imported.serial &&
	                 (retry->full_after_load || (active && eligible));
	// The pending full pass is independent of the last wire or retry SOA.
	// Import grants acceptance, not proof that the current recipients were tried.
	return (full || uncaptured || dependent) && !notify_ledger_full_covered(zone, imported);
}

void zone_timers_imported(zone_t *zone)
{
	pthread_mutex_lock(&zone->preferred_lock);
	forget_inherited(&zone->notify_ledger);
	zone_timers_t *timers = zone->timers;
	kserial_t ack = { timers->last_notified_serial, timers->flags & LAST_NOTIFIED_SERIAL_VALID };
	if (ack.valid) {
		bool captured = zone->delivery != NULL && ack.serial == zone->notify_serial.serial;
		bool hold = import_owed(zone, ack, captured);
		if (captured) {
			zone->notify_ledger.owed = (kserial_t){ ack.serial, hold };
			if (hold) {
				zone->notify_serial.valid = true;
				zone->notify_ledger.restore = NOTIFY_RESTORE_WAIT;
			}
		}
		if (hold) {
			zone->notify_ledger.withdrawn = ack;
			zone->notify_ledger.outstanding = 1; // Unknown until observation after SOA publication.
			reset_waiting(zone->delivery);
			hold_credit(zone, ack);
			timers->flags &= ~LAST_NOTIFIED_SERIAL_VALID;
		}
	}
	timers->flags |= TIMERS_MODIFIED;
	pthread_mutex_unlock(&zone->preferred_lock);
}
