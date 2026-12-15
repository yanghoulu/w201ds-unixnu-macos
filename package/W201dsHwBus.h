// SPDX-License-Identifier: BSD-2-Clause-Patent
// Shared low-level hardware bus & peripheral probes for ZTE W201DS (Unisoc T760 / UMS9620-AB).
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// UMP9620 PMIC ADI (0x64400000, 15-bit write channel at +0x20000)
bool     w201ds_adi_init(void);
uint16_t w201ds_adi_read16(uint16_t reg);
void     w201ds_adi_write16(uint16_t reg, uint16_t val);

// Hardware PMIC power-off & WDT reset (silicon-verified from W201DS stock uboot_a)
void     w201ds_pmic_poweroff(void);
void     w201ds_pmic_reboot(void);

// AP-AHB I2C6 @ 0x222a0000 (SGM41513 charger @ 0x1a / BQ2560x @ 0x6b)
bool     w201ds_i2c_read8(uint8_t slave7, uint8_t reg, uint8_t *out);
bool     w201ds_i2c_write8(uint8_t slave7, uint8_t reg, uint8_t val);

// Display rotation flags synced between GopDisplay and W201dsTouch
// bit 0 = flipH, bit 1 = flipV, bit 2 = transpose (matches native_legacy_copy_rotated_scanout)
extern volatile uint32_t w201ds_display_rot_flags;

// Stage 5A-4 peripheral probes (called from Macos27Services.cpp)
void     w201ds_battery_probe(void);
void     w201ds_usb_probe(void);
void     w201ds_touch_probe(void);

#ifdef __cplusplus
}
#endif
