#pragma once
#include <stdint.h>

#define TB710FU_BACKLIGHT_MAX_NITS 500u
#define TB710FU_SY7758_MAX_LEVEL   4095u

static inline unsigned tb710fu_backlight_level_for_percent(unsigned percent) {
    return (percent * TB710FU_SY7758_MAX_LEVEL) / 100u;
}
static inline unsigned tb710fu_backlight_milli_nits_for_level(unsigned level, unsigned max_nits) {
    return (unsigned)(((uint64_t)level * (uint64_t)max_nits * 1000ULL) / TB710FU_SY7758_MAX_LEVEL);
}
