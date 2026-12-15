#pragma once
#include <stdbool.h>
#include <stdint.h>

static inline bool tb710fu_backlight_start_native(int *percent) {
    if (percent) *percent = 80;
    return false;
}
static inline bool tb710fu_backlight_power(bool on) {
    (void)on;
    return false;
}
static inline bool tb710fu_backlight_is_off(void) {
    return false;
}
static inline void tb710fu_touch_set_refresh_hz(unsigned hz) {
    (void)hz;
}
