// SPDX-License-Identifier: BSD-2-Clause-Patent
// W201DS (UMS9620) adaptations for the imported e5 Mali-G57 kernel driver.
//
// These glue the e5 driver to W201DS-owned primitives:
//   - PMIC ADI access comes from W201dsBattery.cpp.
//   - GIC SPI attachment comes from the W201DS ArmCpu component. Upstream
//     ArmCpu exposes attach/mask, while e5's copy exposes a masked-attach
//     variant plus enable/detach/count. The wrappers below map those calls
//     onto attach/mask. detach/count are best-effort until W201DS uses the
//     e5 ArmCpu patch or adds the missing operations.
//   - Display/input hooks return inert values; the first milestone is GPU
//     register/MMU/submit bring-up, not framebuffer scanout.

#include <IOKit/IOLib.h>
#include <IOKit/IOTypes.h>
#include <stddef.h>
#include <stdint.h>

extern "C" {
bool w201ds_adi_init(void);
uint16_t w201ds_adi_read16(uint16_t reg);
void w201ds_adi_write16(uint16_t reg, uint16_t val);

IOReturn armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *),
                           void *context, uint32_t *readback, uint64_t *router);
IOReturn armcpu_spi_mask(uint32_t intid, bool masked);
}

extern "C" unsigned e5_pmic_peek(unsigned off)
{
    if (off > 0xffffU || !w201ds_adi_init()) return 0xffffU;
    return w201ds_adi_read16(static_cast<uint16_t>(off));
}

extern "C" int e5_pmic_rmw(unsigned off, unsigned mask, unsigned val)
{
    if (off > 0xffffU || !w201ds_adi_init()) return -1;
    uint16_t reg = static_cast<uint16_t>(off);
    uint16_t before = w201ds_adi_read16(reg);
    uint16_t want = static_cast<uint16_t>((before & ~mask) | (val & mask));
    w201ds_adi_write16(reg, want);
    uint16_t after = w201ds_adi_read16(reg);
    return ((after & mask) == (want & mask)) ? 0 : -1;
}

extern "C" void e5_kputc(char c)
{
    static char line[512];
    static unsigned len;
    if (c == '\n') {
        line[len] = '\0';
        printf("%s\n", line);
        len = 0;
    } else if (len < sizeof(line) - 1) {
        line[len++] = c;
    }
}

extern "C" bool e5_display_gpu_scanout_owned(void) { return false; }
extern "C" unsigned e5_input_presented_frames(void) { return 0; }
extern "C" bool e5_input_emit_frame(unsigned, const uint16_t *, size_t) { return false; }

extern "C" IOReturn armcpu_spi_attach_masked(uint32_t intid, bool edge,
                                             void (*handler)(void *), void *context,
                                             uint32_t *readback, uint64_t *router)
{
    IOReturn result = armcpu_spi_attach(intid, edge, handler, context, readback, router);
    if (result == kIOReturnSuccess) (void)armcpu_spi_mask(intid, true);
    return result;
}

extern "C" IOReturn armcpu_spi_set_enabled(uint32_t intid, bool enabled, void *)
{
    return armcpu_spi_mask(intid, !enabled);
}

extern "C" void armcpu_spi_mask_irq(uint32_t intid, void *)
{
    (void)armcpu_spi_mask(intid, true);
}

extern "C" IOReturn armcpu_spi_detach(uint32_t intid, void *)
{
    (void)armcpu_spi_mask(intid, true);
    return kIOReturnSuccess;
}

extern "C" uint64_t armcpu_spi_count(uint32_t)
{
    return 0;
}
