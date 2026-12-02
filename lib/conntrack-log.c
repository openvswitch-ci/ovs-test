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

#include <config.h>

#include "conntrack-log.h"

#include "coverage.h"
#include "ct-dpif.h"
#include "openvswitch/dynamic-string.h"
#include "openvswitch/vlog.h"
#include "ovs-thread.h"
#include "timeval.h"
#include "unixctl.h"
#include "util.h"

VLOG_DEFINE_THIS_MODULE(conntrack_log);

/* Lines skipped because the rate limit below was exceeded. */
COVERAGE_DEFINE(conntrack_log_ratelimited);

atomic_bool conntrack_log_enabled_flag = false;
atomic_bool conntrack_log_all_zones = true;
atomic_uint32_t conntrack_log_zones[CT_LOG_ZONE_WORDS];

/* At most 1000 lines per second on average.  Purges arrive in clumps (a sweep
 * pass or a flush), so allow a burst of 10000 lines.  'ovs-appctl
 * vlog/disable-rate-limit conntrack_log' lifts the limit. */
static struct vlog_rate_limit ct_log_rl = VLOG_RATE_LIMIT_INIT(60000, 10000);

/* Each thread that logs (the 'ct_clean' thread, and the main thread for a
 * flush) builds its lines in its own buffer, reused from line to line rather
 * than allocated each time, and freed when the thread exits. */
static ovsthread_key_t ct_log_ds_key;

static void
ct_log_ds_destroy(void *ds_)
{
    struct ds *ds = ds_;

    ds_destroy(ds);
    free(ds);
}

/* Returns this thread's line buffer, empty. */
static struct ds *
ct_log_get_ds(void)
{
    struct ds *ds = ovsthread_getspecific(ct_log_ds_key);

    if (!ds) {
        ds = xmalloc(sizeof *ds);
        ds_init(ds);
        ovsthread_setspecific(ct_log_ds_key, ds);
    }
    ds_clear(ds);
    return ds;
}

static void ct_log_unixctl_set(struct unixctl_conn *, int, const char *[],
                               void *);
static void ct_log_unixctl_show(struct unixctl_conn *, int, const char *[],
                                void *);

void
conntrack_log_init(void)
{
    static struct ovsthread_once once = OVSTHREAD_ONCE_INITIALIZER;

    if (ovsthread_once_start(&once)) {
        ovsthread_key_create(&ct_log_ds_key, ct_log_ds_destroy);
        unixctl_command_register("conntrack/log-set",
                                 "[enable|disable] [zones=all|LIST]",
                                 0, 2, ct_log_unixctl_set, NULL);
        unixctl_command_register("conntrack/log-show", "", 0, 0,
                                 ct_log_unixctl_show, NULL);
        ovsthread_once_done(&once);
    }
}

static const char *
ct_log_reason_name(enum ct_log_reason reason)
{
    switch (reason) {
    case CT_LOG_R_EXPIRED:
        return "expired";
    case CT_LOG_R_FLUSHED:
        return "flushed";
    case CT_LOG_R_REPLACED:
        return "replaced";
    case CT_LOG_R_SHUTDOWN:
        break;              /* Never logged; see conn_clean(). */
    }
    OVS_NOT_REACHED();
}

/* Logs 'conn's whole lifecycle in one line: the connection as
 * "dpctl/dump-conntrack" would report it, followed by when it started and
 * ended, how long it lived, and why it was purged.  See the comment on
 * conntrack_log_conn() in conntrack-log.h: this runs inline, on whichever
 * thread is already removing 'conn'. */
void
conntrack_log_conn(enum ct_log_reason reason, struct conn *conn)
{
    long long now, wall_off, expiration, end;
    struct ct_dpif_entry entry;
    struct ds *ds;

    /* vlog_should_drop() also says "drop" when INFO is disabled for this
     * module; check that first so that it is not counted as rate-limited. */
    if (!VLOG_IS_INFO_ENABLED()) {
        return;
    }
    if (VLOG_DROP_INFO(&ct_log_rl)) {
        COVERAGE_INC(conntrack_log_ratelimited);
        return;
    }

    /* The connection ended when it expired, which for an entry purged by the
     * sweep can be well before now, if the sweep is behind.  A flushed entry
     * that had not expired yet ends now.  conn_force_expire() sets the
     * expiration of a connection replaced by a new one to 0, which no other
     * path does; its end time is not known, so it ends now.  'created' and
     * 'expiration' are both time_msec() (monotonic) values; 'wall_off'
     * converts them to UTC.  The clocks are only read here, once a line is
     * known to be written. */
    now = time_msec();
    wall_off = time_wall_msec() - now;
    atomic_read_relaxed(&conn->expiration, &expiration);
    if (!expiration) {
        reason = CT_LOG_R_REPLACED;
        end = now;
    } else {
        end = MIN(expiration, now);
    }

    conn_to_ct_dpif_entry(conn, &entry, now);

    ds = ct_log_get_ds();
    ct_dpif_format_entry(&entry, ds, false, false);
    ds_put_strftime_msec(ds, ",start=%Y-%m-%dT%H:%M:%S.###Z",
                         conn->created + wall_off, true);
    ds_put_strftime_msec(ds, ",stop=%Y-%m-%dT%H:%M:%S.###Z",
                         end + wall_off, true);
    ds_put_format(ds, ",age=%lldms,reason=%s",
                  end - conn->created, ct_log_reason_name(reason));

    VLOG_INFO("%s", ds_cstr(ds));
    ct_dpif_entry_uninit(&entry);
}

/* Parses a comma-separated 'spec' into either a single-zone bitmap in
 * 'words' or, for the literal "all", '*all' -- the two are mutually
 * exclusive, so e.g. "5,all" or "all,5" is rejected rather than silently
 * preferring one of them. */
static bool
ct_log_parse_zones(const char *spec, uint32_t words[CT_LOG_ZONE_WORDS],
                   bool *all)
{
    char *copy = xstrdup(spec), *save = NULL, *tok;
    bool saw_all = false, saw_specific = false;
    bool ok = true;

    memset(words, 0, CT_LOG_ZONE_WORDS * sizeof *words);
    for (tok = strtok_r(copy, ",", &save); tok && ok;
         tok = strtok_r(NULL, ",", &save)) {
        unsigned int lo, hi;
        int n;

        if (!strcmp(tok, "all")) {
            ok = !saw_all && !saw_specific;
            saw_all = true;
        } else if (saw_all) {
            ok = false;
        } else if (ovs_scan(tok, "%u-%u%n", &lo, &hi, &n) && !tok[n]
                   && lo <= hi && hi <= UINT16_MAX) {
            for (unsigned int z = lo; z <= hi; z++) {
                words[z / 32] |= UINT32_C(1) << (z % 32);
            }
            saw_specific = true;
        } else if (str_to_uint(tok, 10, &lo) && lo <= UINT16_MAX) {
            words[lo / 32] |= UINT32_C(1) << (lo % 32);
            saw_specific = true;
        } else {
            ok = false;
        }
    }
    *all = saw_all;
    free(copy);
    return ok;
}

static void
ct_log_set_zones(const uint32_t words[CT_LOG_ZONE_WORDS], bool all)
{
    /* Write the bitmap before dropping "all", and raise "all" first, so that
     * a concurrent reader never sees a filter that is neither the old nor
     * the new one for a zone that is in both. */
    if (all) {
        atomic_store_relaxed(&conntrack_log_all_zones, true);
        return;
    }
    for (int i = 0; i < CT_LOG_ZONE_WORDS; i++) {
        atomic_store_relaxed(&conntrack_log_zones[i], words[i]);
    }
    atomic_store_explicit(&conntrack_log_all_zones, false,
                          memory_order_release);
}

static void
ct_log_format_zones(struct ds *ds)
{
    bool all;
    int start = -1;

    atomic_read_relaxed(&conntrack_log_all_zones, &all);
    if (all) {
        ds_put_cstr(ds, "all");
        return;
    }

    for (int z = 0; z <= UINT16_MAX + 1; z++) {
        bool set = false;

        if (z <= UINT16_MAX) {
            uint32_t word;

            atomic_read_relaxed(&conntrack_log_zones[z / 32], &word);
            set = word & (UINT32_C(1) << (z % 32));
        }
        if (set && start < 0) {
            start = z;
        } else if (!set && start >= 0) {
            ds_put_format(ds, "%s%d", ds->length && ds_last(ds) != ' '
                          ? "," : "", start);
            if (z - 1 != start) {
                ds_put_format(ds, "-%d", z - 1);
            }
            start = -1;
        }
    }
    if (ds_last(ds) == ' ') {
        ds_put_cstr(ds, "none");
    }
}

void
conntrack_log_set(bool enable)
{
    /* Release: pairs with the acquire in conntrack_log_enabled(), so a
     * reader that sees 'enabled' also sees a consistent zone filter. */
    atomic_store_explicit(&conntrack_log_enabled_flag, enable,
                          memory_order_release);
}

static void
ct_log_unixctl_set(struct unixctl_conn *conn, int argc, const char *argv[],
                   void *aux OVS_UNUSED)
{
    bool new_enabled, have_enabled = false;
    bool have_zones = false, all_zones = false;
    uint32_t *zone_words = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "enable")) {
            new_enabled = true;
            have_enabled = true;
        } else if (!strcmp(argv[i], "disable")) {
            new_enabled = false;
            have_enabled = true;
        } else if (!strncmp(argv[i], "zones=", 6)) {
            if (!zone_words) {
                zone_words = xmalloc(CT_LOG_ZONE_WORDS * sizeof *zone_words);
            }
            if (!ct_log_parse_zones(argv[i] + 6, zone_words, &all_zones)) {
                free(zone_words);
                unixctl_command_reply_error(conn, "invalid zones list");
                return;
            }
            have_zones = true;
        } else {
            free(zone_words);
            unixctl_command_reply_error(conn, "unknown argument");
            return;
        }
    }

    if (have_zones) {
        ct_log_set_zones(zone_words, all_zones);
    }
    free(zone_words);

    if (have_enabled) {
        bool cur_enabled;

        atomic_read_relaxed(&conntrack_log_enabled_flag, &cur_enabled);
        if (new_enabled != cur_enabled) {
            atomic_store_explicit(&conntrack_log_enabled_flag, new_enabled,
                                  memory_order_release);
        }
    }
    unixctl_command_reply(conn, NULL);
}

static void
ct_log_unixctl_show(struct unixctl_conn *conn, int argc OVS_UNUSED,
                    const char *argv[] OVS_UNUSED, void *aux OVS_UNUSED)
{
    struct ds ds = DS_EMPTY_INITIALIZER;
    bool enabled;

    atomic_read_relaxed(&conntrack_log_enabled_flag, &enabled);

    ds_put_format(&ds, "logging: %s\n", enabled ? "enabled" : "disabled");
    ds_put_cstr(&ds, "zones: ");
    ct_log_format_zones(&ds);
    ds_put_char(&ds, '\n');
    unixctl_command_reply(conn, ds_cstr(&ds));
    ds_destroy(&ds);
}
