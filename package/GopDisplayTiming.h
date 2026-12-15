/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TB710FU_GOP_DISPLAY_TIMING_H
#define TB710FU_GOP_DISPLAY_TIMING_H

#include <stdbool.h>
#include <stdint.h>

/* All times are mach absolute ticks. The timer runs just behind the expected
 * IRQ (260 us at 120 Hz). Never advertise this scheduling margin as part of
 * the panel period. A zero stamp asks the caller to rearm without sending. */
static inline uint64_t tb710fu_vsync_tick(uint64_t now, uint64_t edge, uint64_t period,
                                         uint64_t last, uint64_t *deadline)
{
    const uint64_t margin = period / 32;
    if (edge && edge <= now && now - edge < period + margin) {
        *deadline = edge + period + margin;
        if (now - edge >= period || (last && (edge <= last || edge - last <= period / 2)))
            return 0;
        return edge;
    }

    /* No recent interrupt. Preserve the software timer's cadence, skipping
     * missed deadlines instead of dispatching a burst after a long stall. */
    *deadline += period;
    if (*deadline <= now) *deadline = now + period;
    return now;
}

/* Telescoping 64-frame hardware period estimator (ported from UniXNU/GopFramebuffer@d0848aa9).
 * Intermediate IRQ jitter cancels across the 64-frame span. */
typedef struct {
    uint64_t span_start;
    uint32_t span_count;
    uint64_t measured;
} Tb710fuPeriodEstimator;

static inline void tb710fu_period_reset(Tb710fuPeriodEstimator *est)
{
    est->span_start = 0;
    est->span_count = 0;
    est->measured = 0;
}

static inline bool tb710fu_period_observe(Tb710fuPeriodEstimator *est, uint64_t now,
                                          uint64_t last, uint64_t nominal)
{
    if (!last || now <= last || !nominal) {
        est->span_start = now;
        est->span_count = 0;
        return false;
    }
    const uint64_t delta = now - last;
    if (delta < nominal - nominal / 8 || delta > nominal + nominal / 8) {
        est->span_start = now;
        est->span_count = 0;
        return false;
    }
    if (est->span_count == 0) {
        est->span_start = last;
        est->span_count = 1;
        return false;
    }
    if (++est->span_count < 64u)
        return false;
    const uint64_t span_avg = (now - est->span_start + est->span_count / 2u) / est->span_count;
    est->measured = est->measured ? (est->measured * 3u + span_avg + 2u) / 4u : span_avg;
    est->span_start = now;
    est->span_count = 0;
    return true;
}

static inline uint64_t tb710fu_continuous_time(uint64_t absolute, uint64_t now_abs, uint64_t now_cont)
{
    return now_cont >= now_abs ? absolute + (now_cont - now_abs) : absolute;
}

/* 7-bin signed Requested_presentation lag histogram:
 * [0..6] = {-2, -1, 0, +1, +2, +3, 4+} refresh periods, [7] = unknown. */
static inline unsigned tb710fu_lag_bin(uint64_t requested, uint64_t shown_at, uint64_t period)
{
    if (!requested || !period)
        return 7u;
    const uint64_t half = period / 2u;
    const uint64_t max_tracked = 7ull * period;
    int64_t periods = 0;
    if (shown_at >= requested) {
        const uint64_t late = shown_at - requested;
        if (late >= max_tracked)
            return 6u;
        periods = (int64_t)((late + half) / period);
    } else {
        const uint64_t early = requested - shown_at;
        if (early >= max_tracked)
            return 0u;
        periods = -(int64_t)((early + half) / period);
    }
    int64_t bin = periods + 2;
    if (bin < 0) bin = 0;
    if (bin >= 7) bin = 6;
    return (unsigned)bin;
}

/* Optional requested-presentation pacing with macOS 27 IOMFBDisplay 2-frame latch-up escape
 * (ported from UniXNU/GopFramebuffer@d0848aa9). Returns true when swap should proceed now. */
static inline bool tb710fu_timed_present_due(uint64_t requested_cont, uint64_t now_abs,
                                             uint64_t now_cont, uint64_t last_frame_end,
                                             uint64_t period, uint64_t horizon,
                                             uint64_t accepted_abs, bool calibrated)
{
    if (!requested_cont || !period || now_cont < now_abs)
        return true;
    const uint64_t asleep = now_cont - now_abs;
    if (requested_cont <= asleep)
        return true;
    const uint64_t requested = requested_cont - asleep;
    if (requested <= now_abs || requested - now_abs <= period / 2u || requested - now_abs > horizon)
        return true;
    const uint64_t anchor = last_frame_end > now_abs ? now_abs : last_frame_end;
    const uint64_t span = period + period / 16u;
    const bool ordinary = accepted_abs && (requested <= accepted_abs || (requested - accepted_abs) <= span);
    const uint64_t max_age = calibrated ? 120ull : 16ull;
    const uint64_t elapsed = anchor ? (now_abs - anchor) : 0ull;
    const uint64_t age_periods = elapsed / period;
    if (!anchor || age_periods >= max_age)
        return ordinary;
    uint64_t next_frame_end = anchor + period;
    if (age_periods > 0) {
        const uint64_t nearest = anchor + ((elapsed + period / 2u) / period) * period;
        const uint64_t dist = nearest > now_abs ? (nearest - now_abs) : (now_abs - nearest);
        const uint64_t uncertainty = age_periods * (calibrated ? (period / 4096u) : (period / 512u));
        if (dist <= uncertainty)
            return ordinary;
        next_frame_end = nearest > now_abs ? nearest : (nearest + period);
    }
    if (requested <= next_frame_end || requested - next_frame_end <= period / 2u)
        return true;
    /* Break Darwin 26/27 2-frame latch-up: when free_pages == 1, WindowServer stamps
     * F(k+2) - 0.125*P (next_frame_end + 0.875*P). Release it immediately while still
     * honoring explicit presentAtTime: / CAMetalDisplayLink targets >= next_frame_end + P. */
    if (age_periods <= 2u &&
        requested > next_frame_end + (period * 3u) / 4u &&
        requested < next_frame_end + period - period / 16u)
        return true;
    return false;
}

#endif
