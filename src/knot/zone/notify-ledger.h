/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#pragma once

#include "knot/zone/serial.h"
#include "libknot/dynarray.h"

typedef enum { NOTIFY_UNTRIED, NOTIFY_EXHAUSTED, NOTIFY_ERROR_REPLY, NOTIFY_ACCEPTED } notify_outcome_t;

// Evidence along one live address list, compared with a report at its wire SOA.
// A gap after a terminal reply matters for exhaustion but not for that reply.
typedef struct {
	notify_outcome_t reply;
	bool gap, gap_before_reply;
} notify_path_t;

bool notify_path_covers(const notify_path_t *path, notify_outcome_t report);

// One slot per captured name, not per address. Only a wire report sets outcome.
typedef struct {
	uint64_t id, policy;     //!< Captured program, replaced only by a wire report.
	uint64_t receipt_policy; //!< Prefer this live program when sealing; never relabel the wire report.
	uint32_t serial;
	uint32_t outcome : 30;
	uint32_t proves_receipt : 1; //!< Report at serial proves receipt_policy, not just a previous receipt.
	uint32_t waiting : 1; //!< A config publication withheld the old timer pending this name.
} notify_program_t;
knot_dynarray_declare(notify_program, notify_program_t, DYNARRAY_VISIBILITY_NORMAL, 2);

// A receipt is a set of indivisible ordered route programs covered by actual attempts at soa.
// No addresses, configuration snapshots or credentials survive idle release.
// Up to eight names fit inline; a larger receipt costs one uint64_t per name.
typedef struct {
	kserial_t soa;
	size_t count;
	union {
		uint64_t small[8];
		uint64_t *keys;
	};
} notify_receipt_t;

typedef struct {
	// Keep the timer decision allocation-free, including on the first failed capture.
	// The recipient-dependent evidence is in the zone's optional delivery storage.
	struct notify_inherited *inherited; //!< Original policy while pruned or withheld, never wire evidence.
	kserial_t credit;               //!< Acceptance at the wire SOA not yet published to timers.
	kserial_t uncaptured;           //!< Scheduler owns this full pass, but capture ran out of memory.
	kserial_t withdrawn;            //!< Prior timer invalidated by a live policy change, not a new wire reply.
	size_t outstanding;             //!< Names not yet covered for that timer, including uncaptured additions.
	kserial_t reserved;             //!< Acceptance belonging to a correcting, rather than the wire, SOA.
	kserial_t owed;                 //!< An outstanding attempt forbids importing a matching timer.
	uint32_t subset_serial;         //!< Credit released after a prune. Re-added debt needs reports, not plan equality.
	bool subset_valid : 1;
	enum { NOTIFY_RESTORE_NONE, NOTIFY_RESTORE_WAIT, NOTIFY_RESTORE_ACK } restore : 2;
} notify_ledger_t;

struct zone;
struct zone_timers;

// All transitions run under preferred_lock. The timer code only applies the
// resulting serial patch; it does not decide what constitutes delivery.
void notify_ledger_capture(struct zone *zone, kserial_t serial, bool keep_credit, bool owed);
void notify_ledger_park(struct zone *zone, uint32_t serial);
void notify_ledger_configured(struct zone *zone, conf_t *conf, conf_t *previous);
void notify_ledger_settled(struct zone *zone, kserial_t serial, uint64_t id);
void notify_ledger_capture_failed(struct zone *zone, conf_t *conf, kserial_t soa);
void notify_ledger_reset(struct zone *zone);
void notify_ledger_purge(struct zone *zone);
void notify_ledger_loaded(struct zone *zone, uint32_t serial, bool notified);
void notify_ledger_apply(const struct zone *zone, struct zone_timers *timers);
bool notify_ledger_credited(const struct zone *zone);
/*! Can same-SOA attempts and receipts account for every current recipient? */
bool notify_ledger_full_covered(struct zone *zone, kserial_t soa);
int notify_ledger_finish_pass(struct zone *zone, bool complete);
int zone_notify_finish_ack(struct zone *zone, bool complete);
bool zone_notify_defer_ack(struct zone *zone, uint32_t serial);
bool zone_notify_serial_notified(const struct zone *zone, uint32_t serial);

/*! Install fresh work. Return whether the last receipt covers this full capture. */
bool notify_ledger_open(struct zone *zone, notify_program_dynarray_t *work, kserial_t soa);
/*! Does an exact key or reported path cover the live program at this SOA?
 *  When sealing, prefer the proven live key in the compact receipt. */
bool notify_ledger_prove(struct zone *zone, kserial_t soa, uint64_t id, uint64_t policy,
                         const notify_path_t *path, bool sealing);
/*! Record a completed program; NOTIFY_UNTRIED changes nothing. Return whether the name's
 *  previous report was at this SOA (its per-endpoint evidence may then be retained). */
bool notify_ledger_attempt(struct zone *zone, kserial_t wire, uint64_t id, uint64_t policy, notify_outcome_t outcome);
void zone_notify_clear(struct zone *zone);
