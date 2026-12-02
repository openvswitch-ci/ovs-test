/*
 * Copyright (c) 2026 Thilak Raj Surendra Babu
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef CONNTRACK_LOG_H
#define CONNTRACK_LOG_H 1

#include <stdbool.h>
#include <stdint.h>

#include "conntrack-private.h"
#include "ovs-atomic.h"

/* Connection tracking event logging.
 *
 * A connection's whole lifecycle is reported in a single line, written when
 * the connection is purged: by the existing 'ct_clean' sweep thread for a
 * normal expiry, or by whichever thread handles an explicit flush.  Neither
 * of those is ever a PMD thread, so the formatting and the vlog write happen
 * inline, right there.  The only state this adds is the 'created' timestamp
 * on struct conn.
 *
 * The only addition to the datapath is storing that timestamp when a
 * connection is created.  Whether to log is checked at purge, off the
 * datapath, with one atomic load (see conntrack_log_enabled()). */

enum ct_log_reason {
    CT_LOG_R_EXPIRED,     /* Timed out. */
    CT_LOG_R_FLUSHED,     /* Removed by an explicit flush. */
    CT_LOG_R_REPLACED,    /* Replaced by a new connection on the same tuple
                           * (conn_force_expire()); found by the sweep. */
    CT_LOG_R_SHUTDOWN,    /* Connection tracker destroyed; never logged. */
};

#define CT_LOG_ZONE_WORDS ((UINT16_MAX + 1) / 32)

extern atomic_bool conntrack_log_enabled_flag;
extern atomic_bool conntrack_log_all_zones;
extern atomic_uint32_t conntrack_log_zones[CT_LOG_ZONE_WORDS];

void conntrack_log_init(void);

/* Turns logging on or off. */
void conntrack_log_set(bool enable);

/* Returns true if logging is enabled for connections in conntrack zone
 * 'zone'.  The zone filter is only looked at once logging is enabled, so the
 * cost when it is disabled is one atomic load. */
static inline bool
conntrack_log_enabled(uint16_t zone)
{
    bool enabled, all_zones;

    atomic_read_explicit(&conntrack_log_enabled_flag, &enabled,
                          memory_order_acquire);
    if (OVS_LIKELY(!enabled)) {
        return false;
    }

    atomic_read_relaxed(&conntrack_log_all_zones, &all_zones);
    if (all_zones) {
        return true;
    } else {
        uint32_t word;

        atomic_read_relaxed(&conntrack_log_zones[zone / 32], &word);
        return word & (UINT32_C(1) << (zone % 32));
    }
}

/* Logs 'conn's lifecycle in one line: its tuple, when it started and ended,
 * how long it lived, and why it was purged.  Called inline by whichever
 * thread is already removing 'conn' -- never a PMD.  Callers must check
 * conntrack_log_enabled() first, so the (small) cost of reading the
 * connection is only paid when logging is on; removal of 'conn' itself must
 * already be unconditional and must never be made to wait on this call,
 * which may itself skip writing a line (and count it as rate-limited)
 * without affecting that removal at all.
 *
 * The line's end time is when 'conn' expired, or the time of the call if it
 * had not expired yet (a flush), so it does not depend on how long the
 * connection waited to be purged.  A connection that was replaced has no
 * recorded end time, so it ends at the time of the call and is logged with
 * reason "replaced", whatever 'reason' the caller passed. */
void conntrack_log_conn(enum ct_log_reason, struct conn *);

#endif /* conntrack-log.h */
