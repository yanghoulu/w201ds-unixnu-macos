// SPDX-License-Identifier: BSD-2-Clause-Patent
// W201DS (UMS9620 / Qogirn6Pro) Mali-G57 hardware bring-up probe.
//
// Board-level register locations come from the W201DS live FDT
// (gpu@23140000, syscon@23000000, syscon@23014000, syscon@64910000,
// syscon@64940000, PMIC DCDC_GPU @ ADI 0x201c) and the e5 Mali-G57
// bring-up sequence. No per-unit data is used; GPU identity and
// capabilities are read at runtime.
//
// Enabled only by boot argument: mali-probe=<mode>
//   bit0: run the probe
//   bit1: also apply the older APB clock writes (fallback experiment)
//   bit2: perform the PMU GPU soft reset (fallback experiment)
//   bit3: skip the ANLG top-DVFS handoff (fallback experiment)
//
// The first successful target is a boot log containing GPU_ID=0x9091xxxx
// and SHADER_PRESENT. Failures return without touching GPU-side windows
// after a failed power check, and never panic by design.

#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

extern "C" {
bool w201ds_adi_init(void);
uint16_t w201ds_adi_read16(uint16_t reg);
void w201ds_adi_write16(uint16_t reg, uint16_t val);
void w201ds_mali_probe(void);
}

namespace {

// W201DS board-level windows. See the header comment for their DTB sources.
constexpr uint64_t kAonBase       = 0x64900000ULL;
constexpr uint32_t kAonLen        = 0x3000U;
constexpr uint32_t kAonGateSet    = 0x1000U;   // SET mirror of word 0
constexpr uint32_t kAonGpuEbBit   = 11U;       // aonapb-gate index 8 = CLK_GPU_EB

constexpr uint64_t kPmuBase       = 0x64910000ULL;
constexpr uint32_t kPmuLen        = 0x3000U;

constexpr uint64_t kAnlgBase      = 0x64940000ULL;
constexpr uint32_t kAnlgLen       = 0x3000U;

constexpr uint64_t kGpuApbBase    = 0x23000000ULL;
constexpr uint32_t kGpuApbLen     = 0x3000U;
constexpr uint64_t kGpuDvfsBase   = 0x23014000ULL;
constexpr uint32_t kGpuDvfsLen    = 0x3000U;
constexpr uint64_t kGpuMmioBase   = 0x23140000ULL;
constexpr uint32_t kGpuMmioLen    = 0x4000U;

// W201DS GPU node properties.
constexpr uint32_t kTopDvfsCfgOff = 0x0d84U;
constexpr uint32_t kTopDvfsCfgBit = 0x40U;     // W201DS DTB mask
constexpr uint32_t kSwDvfsCtrlOff = 0x04b8U;
constexpr uint32_t kSwDvfsCtrlBit = 0x01U;
constexpr uint32_t kGpuApbCoreEbOff = 0x00U;
constexpr uint32_t kGpuApbCoreEbBit = 0x04U;
constexpr uint32_t kPmuGpllCfgOff = 0x0a20U;
constexpr uint32_t kPmuForceShutdownOff = 0x02c4U;
constexpr uint32_t kPmuForceShutdownBit = (1U << 25);
constexpr uint32_t kPmuTopStateOff = 0x0500U;
constexpr uint32_t kPmuTopStateMask = 0x1f0000U;
constexpr uint32_t kPmuGpuSoftResetOff = 0x0b98U;
constexpr uint32_t kPmuGpuSoftResetBit = 0x04U;
constexpr uint32_t kDvfsFreqUpdOff = 0x09acU;
constexpr uint32_t kDvfsFreqUpdMask = 0x03U;
constexpr uint32_t kDvfsIndexOff = 0x0794U;
constexpr uint32_t kDvfsIndexMask = 0x07U;
constexpr uint32_t kDvfsIndex384MHz = 3U;      // W201DS OPP: 384 MHz / 600 mV
constexpr uint16_t kPmicDcdcGpuPd = 0x201cU;
constexpr uint16_t kPmicDcdcGpuPdBit = 0x0008U; // 0 = enabled

struct Window {
    IOMemoryMap *map = nullptr;
    volatile uint32_t *va = nullptr;
};

bool mapWindow(uint64_t pa, uint32_t len, Window *out)
{
    if (out->va) return true;
    IOMemoryDescriptor *desc = IOMemoryDescriptor::withPhysicalAddress(
        static_cast<IOPhysicalAddress>(pa), static_cast<IOByteCount>(len), kIODirectionInOut);
    if (!desc) {
        printf("W201DS Mali: map desc failed pa=0x%llx\n", static_cast<unsigned long long>(pa));
        return false;
    }
    IOMemoryMap *map = desc->map(kIOMapAnywhere | kIOMapInhibitCache);
    desc->release();
    if (!map || !map->getVirtualAddress() || map->getLength() < len) {
        printf("W201DS Mali: map failed pa=0x%llx len=0x%x got=0x%llx\n",
               static_cast<unsigned long long>(pa), len,
               static_cast<unsigned long long>(map ? map->getLength() : 0));
        if (map) map->release();
        return false;
    }
    out->map = map;   // deliberately leaked for the kernel lifetime
    out->va = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
    return true;
}

inline void barrier()
{
    __asm__ volatile("dsb sy" ::: "memory");
}

inline uint32_t rd32(volatile uint32_t *base, uint32_t off)
{
    return base[off / 4U];
}

inline void wr32(volatile uint32_t *base, uint32_t off, uint32_t val)
{
    base[off / 4U] = val;
    barrier();
}

inline void rmw32(volatile uint32_t *base, uint32_t off, uint32_t mask, uint32_t val)
{
    uint32_t v = rd32(base, off);
    v = (v & ~mask) | (val & mask);
    wr32(base, off, v);
}

bool waitTopState(volatile uint32_t *pmu, const char *tag)
{
    for (int i = 0; i < 200; ++i) {
        if ((rd32(pmu, kPmuTopStateOff) & kPmuTopStateMask) == 0) return true;
        IODelay(50);
    }
    printf("W201DS Mali: top state stuck %s: 0x%08x\n", tag, rd32(pmu, kPmuTopStateOff));
    return false;
}

} // namespace

extern "C" void w201ds_mali_probe(void)
{
    uint32_t mode = 0;
    if (!PE_parse_boot_argn("mali-probe", &mode, sizeof(mode)) || (mode & 1U) == 0) return;

    const bool legacyClk = (mode & 2U) != 0;
    const bool softReset = (mode & 4U) != 0;
    const bool skipAnlg  = (mode & 8U) != 0;
    printf("W201DS Mali: probe start mode=0x%x legacy=%u reset=%u skip-anlg=%u\n",
           mode, legacyClk, softReset, skipAnlg);

    if (!w201ds_adi_init()) {
        printf("W201DS Mali: ADI init failed\n");
        return;
    }

    Window aon, pmu, anlg, apb, dvfs, mmio;

    // 1. Open the AON gate for the GPU windows (gpu_eb).
    if (!mapWindow(kAonBase, kAonLen, &aon)) return;
    printf("W201DS Mali: AON w0 before=0x%08x gpu_eb=%u\n",
           rd32(aon.va, 0), (rd32(aon.va, 0) >> kAonGpuEbBit) & 1U);
    wr32(aon.va, kAonGateSet, 1U << kAonGpuEbBit);
    IOSleep(2);
    printf("W201DS Mali: AON w0 after=0x%08x gpu_eb=%u\n",
           rd32(aon.va, 0), (rd32(aon.va, 0) >> kAonGpuEbBit) & 1U);
    if (((rd32(aon.va, 0) >> kAonGpuEbBit) & 1U) == 0) {
        printf("W201DS Mali: gpu_eb did not latch; abort before GPU-island maps\n");
        return;
    }

    if (!mapWindow(kPmuBase, kPmuLen, &pmu)) return;

    // 2. Hand GPU DVFS to the hardware engine, matching the W201DS DTB masks.
    if (!skipAnlg) {
        if (!mapWindow(kAnlgBase, kAnlgLen, &anlg)) return;
        rmw32(anlg.va, kTopDvfsCfgOff, kTopDvfsCfgBit, 0);
        rmw32(anlg.va, kSwDvfsCtrlOff, kSwDvfsCtrlBit, 0);
    }

    // 3. GPLL force-off clear, force-on set, then GPU DCDC enable.
    rmw32(pmu.va, kPmuGpllCfgOff, 0x02U, 0);
    IODelay(100);
    rmw32(pmu.va, kPmuGpllCfgOff, 0x01U, 0x01U);
    IODelay(150);

    uint16_t dcdcBefore = w201ds_adi_read16(kPmicDcdcGpuPd);
    w201ds_adi_write16(kPmicDcdcGpuPd, static_cast<uint16_t>(dcdcBefore & ~kPmicDcdcGpuPdBit));
    IOSleep(1);
    uint16_t dcdcAfter = w201ds_adi_read16(kPmicDcdcGpuPd);
    printf("W201DS Mali: pmic 0x201c before=0x%04x after=0x%04x\n", dcdcBefore, dcdcAfter);
    if ((dcdcAfter & kPmicDcdcGpuPdBit) != 0) {
        printf("W201DS Mali: DCDC_GPU not enabled; abort before GPU-island maps\n");
        return;
    }
    IODelay(400);

    // 4. Leave forced shutdown; soft reset is opt-in because the reset
    //    sub-block carries its own power gate.
    rmw32(pmu.va, kPmuForceShutdownOff, kPmuForceShutdownBit, 0);
    if (softReset) {
        rmw32(pmu.va, kPmuGpuSoftResetOff, kPmuGpuSoftResetBit, kPmuGpuSoftResetBit);
        IODelay(10);
        rmw32(pmu.va, kPmuGpuSoftResetOff, kPmuGpuSoftResetBit, 0);
        IODelay(300);
    }
    IODelay(300);
    if (!waitTopState(pmu.va, "before GPU APB map")) return;

    // 5. The island is up: map GPU APB, open clk_core_gpu_eb, re-check.
    if (!mapWindow(kGpuApbBase, kGpuApbLen, &apb)) return;
    printf("W201DS Mali: GPU APB w0=0x%08x\n", rd32(apb.va, 0));
    rmw32(apb.va, kGpuApbCoreEbOff, kGpuApbCoreEbBit, kGpuApbCoreEbBit);
    IODelay(400);
    if (!waitTopState(pmu.va, "after clk_core_gpu_eb")) return;
    if (legacyClk) {
        wr32(apb.va, 0x04U, (1U << 0) | (1U << 8));
        wr32(apb.va, 0x08U, (1U << 0) | (1U << 8));
        wr32(apb.va, 0x0cU, (1U << 0));
        IODelay(10);
        printf("W201DS Mali: legacy APB clock writes applied\n");
    }

    // 6. Hardware DVFS handshake through the GPU DVFS APB, index 3 = 384 MHz.
    if (!mapWindow(kGpuDvfsBase, kGpuDvfsLen, &dvfs)) return;
    rmw32(dvfs.va, kDvfsFreqUpdOff, kDvfsFreqUpdMask, 1);
    rmw32(dvfs.va, kDvfsIndexOff, kDvfsIndexMask, kDvfsIndex384MHz);
    IODelay(500);

    // 7. Identity/capability readback. These reads happen only after the
    //    power and clock gates have been validated.
    if (!mapWindow(kGpuMmioBase, kGpuMmioLen, &mmio)) return;
    uint32_t gpuId = rd32(mmio.va, 0x0000);
    uint32_t l2Features = rd32(mmio.va, 0x0004);
    uint32_t coreFeatures = rd32(mmio.va, 0x0008);
    uint32_t tilerFeatures = rd32(mmio.va, 0x000c);
    uint32_t memFeatures = rd32(mmio.va, 0x0010);
    uint32_t mmuFeatures = rd32(mmio.va, 0x0014);
    uint32_t asPresent = rd32(mmio.va, 0x0018);
    uint32_t jsPresent = rd32(mmio.va, 0x001c);
    uint32_t shaderLo = rd32(mmio.va, 0x0100);
    uint32_t shaderHi = rd32(mmio.va, 0x0104);
    printf("W201DS Mali: GPU_ID=0x%08x SHADER=0x%08x%08x L2=0x%08x CORE=0x%08x "
           "TILER=0x%08x MEM=0x%08x MMU=0x%08x AS=0x%08x JS=0x%08x\n",
           gpuId, shaderHi, shaderLo, l2Features, coreFeatures, tilerFeatures,
           memFeatures, mmuFeatures, asPresent, jsPresent);
    printf("W201DS Mali: probe %s top=0x%08x pmic201c=0x%04x\n",
           ((gpuId & 0xffff0000U) == 0x90910000U) ? "PASS" : "CHECK",
           rd32(pmu.va, kPmuTopStateOff), w201ds_adi_read16(kPmicDcdcGpuPd));
}
