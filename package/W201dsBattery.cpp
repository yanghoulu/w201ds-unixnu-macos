// SPDX-License-Identifier: BSD-2-Clause-Patent
// ZTE W201DS (UMS9620-AB) shared ADI/I2C bus, UMP9620 hardware reset/poweroff,
// and real hardware battery IOPMPowerSource (UMP9620 FGU @ ADI 0x800 + SGM41513 @ I2C 0x222a0000).
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <kern/thread.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "W201dsHwBus.h"

extern "C" {
volatile uint32_t w201ds_display_rot_flags = 0;
volatile int32_t  w201ds_battery_stats[8]  = {0};
void w201ds_pmic_wdt_test(uint32_t mode);
}

namespace {

// UMS9620 ADI controller (DT: /soc/aon/spi@400000, AON base 0x64000000)
constexpr uint64_t kAdiPhysBase        = 0x64400000ULL;
constexpr uint64_t kAdiMapSize         = 0x00030000ULL;
constexpr uint32_t kAdiRdCmd           = 0x0028U;
constexpr uint32_t kAdiRdData          = 0x002CU;
constexpr uint32_t kAdiRdBusy          = (1U << 31);
constexpr uint32_t kAdiWriteChanOffset = 0x20000U;

// UMP9620 PMIC registers (silicon-verified from stock uboot_a & uboot_log)
constexpr uint16_t kPmicWdtLoadLow     = 0x0040U;
constexpr uint16_t kPmicWdtLoadHigh    = 0x0044U;
constexpr uint16_t kPmicWdtCtrl        = 0x0048U;
constexpr uint16_t kPmicWdtIntClr      = 0x004CU;
constexpr uint16_t kPmicWdtIntRaw      = 0x0050U;
constexpr uint16_t kPmicWdtLock        = 0x0060U;
constexpr uint16_t kPmicModuleEn0      = 0x2008U;
constexpr uint16_t kPmicRtcClkEn0      = 0x2010U;
constexpr uint16_t kPmicFguVoltVal     = 0x0820U; // SC27XX_FGU_VOLTAGE
constexpr uint16_t kPmicFguCurtVal     = 0x082CU; // SC27XX_FGU_CURRENT
constexpr uint16_t kPmicFguCalib       = 0x0C4CU; // PMIC efuse calib@4 (fgu_calib, nvmem)
constexpr uint16_t kPmicPowerPdHw      = 0x2020U;
constexpr uint16_t kPmicPwrWrProt      = 0x23D0U;

// FGU conversion factors. The per-device value comes from the PMIC efuse
// fgu_calib cell (referenced by the board DT node fgu@800) and is read at
// runtime. The resistance values are board-level and named by the W201DS DT:
// sprd,calib-resistance-micro-ohms = 4850 and the SC27XX ideal 20 mOhm.
constexpr int32_t  kFguIdealResistanceUOhm = 20000;
constexpr int32_t  kFguCalibResistanceUOhm = 4850;
constexpr int32_t  kFguCurBase         = 0x2000;
constexpr int32_t  kFguVolFallback     = 700;  // conservative nominal fallback
constexpr int32_t  kFguCurFallback     = 679;  // 700 * 4 * 4850 / 20000
int32_t            gFguVol1000mVAdc    = kFguVolFallback;
int32_t            gFguCur1000mAAdc    = kFguCurFallback;
bool               gFguCalibLoaded     = false;
constexpr uint32_t kDesignCapacityMah  = 7670U;

void loadFguCalibration()
{
    if (gFguCalibLoaded) {
        return;
    }
    gFguCalibLoaded = true;
    uint16_t raw = w201ds_adi_read16(kPmicFguCalib);
    int32_t calib = static_cast<int32_t>(raw & 0x01FFU);
    int32_t cal4200 = calib + 6963 - 4096 - 256;
    int32_t vol = (cal4200 * 10 + 21) / 42;
    int32_t cur = (vol * 4 * kFguCalibResistanceUOhm +
                   kFguIdealResistanceUOhm / 2) / kFguIdealResistanceUOhm;
    bool valid = (raw != 0xFFFFU) && (raw != 0U) && (cal4200 > 0) &&
                 (vol > 0) && (cur > 0);
    if (valid) {
        gFguVol1000mVAdc = vol;
        gFguCur1000mAAdc = cur;
    } else {
        gFguVol1000mVAdc = kFguVolFallback;
        gFguCur1000mAAdc = kFguCurFallback;
    }
    printf("W201DS Battery: FGU calib raw=%04x cal4200=%d vol1000=%d cur1000=%d%s\n",
           (unsigned)raw, cal4200, gFguVol1000mVAdc, gFguCur1000mAAdc,
           valid ? "" : " (fallback)");
}

// Exact 21-point OCV table from W201DS DTB /battery ocv-capacity-table-0
struct OcvPoint {
    int32_t mv;
    int32_t pct;
};
constexpr OcvPoint kOcvTable[] = {
    {4381, 100}, {4327, 95}, {4270, 90}, {4212, 85}, {4157, 80},
    {4104, 75},  {4054, 70}, {4005, 65}, {3956, 60}, {3897, 55},
    {3864, 50},  {3838, 45}, {3817, 40}, {3799, 35}, {3783, 30},
    {3762, 25},  {3743, 20}, {3718, 15}, {3691, 10}, {3677, 5},
    {3400, 0},
};

// AP-AHB I2C @ 0x222a0000 (DT: /soc/ap-ahb/i2c@22a0000 -> SGM41513 @ 0x1a / BQ2560x @ 0x6b)
constexpr uint64_t kI2cPhysBase        = 0x222A0000ULL;
constexpr uint64_t kI2cMapSize         = 0x00001000ULL;
constexpr uint32_t kI2cStatus          = 0x014U;
constexpr uint32_t kI2cAddrRst         = 0x02CU;
constexpr uint32_t kI2cArmCmdWr        = 0x134U;
constexpr uint32_t kI2cArmDatWr        = 0x138U;
constexpr uint32_t kI2cArmRdCmd        = 0x13CU;
constexpr uint32_t kI2cArmRdData       = 0x140U;
constexpr uint32_t kI2cArmDebug1       = 0x148U;
constexpr uint8_t  kSgm41513Addr       = 0x1AU;
constexpr uint8_t  kBq2560xAddr        = 0x6BU;

IOMemoryMap       *gAdiMap   = nullptr;
volatile uint8_t  *gAdiVa    = nullptr;
IOLock            *gAdiLock  = nullptr;

IOMemoryMap       *gI2cMap   = nullptr;
volatile uint8_t  *gI2cVa    = nullptr;
IOLock            *gI2cLock  = nullptr;

inline void mmioWrite32(volatile uint8_t *base, uint32_t off, uint32_t val)
{
    *reinterpret_cast<volatile uint32_t *>(base + off) = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

inline uint32_t mmioRead32(volatile uint8_t *base, uint32_t off)
{
    uint32_t v = *reinterpret_cast<volatile uint32_t *>(base + off);
    __asm__ volatile("dsb sy" ::: "memory");
    return v;
}

uint16_t adiReadUnlocked(uint16_t reg)
{
    if (!gAdiVa) {
        return 0xFFFFU;
    }
    mmioWrite32(gAdiVa, kAdiRdCmd, reg);
    for (uint32_t i = 0; i < 4000; ++i) {
        uint32_t v = mmioRead32(gAdiVa, kAdiRdData);
        if ((v & kAdiRdBusy) == 0) {
            return static_cast<uint16_t>(v & 0xFFFFU);
        }
        IODelay(1);
    }
    return 0xFFFFU;
}

void adiWriteUnlocked(uint16_t reg, uint16_t val)
{
    if (!gAdiVa) {
        return;
    }
    mmioWrite32(gAdiVa, kAdiWriteChanOffset + reg, val);
}

bool ensureI2cMapped()
{
    if (gI2cVa) {
        return true;
    }
    if (!gI2cLock) {
        gI2cLock = IOLockAlloc();
    }
    // Enable AP-AHB I2C6 gate (DT: /soc/apahb-gate @ 0x20000000, clk_id=15 -> atomic SET +0x1000)
    IOMemoryDescriptor *clkDesc = IOMemoryDescriptor::withPhysicalAddress(
        0x20000000ULL, 0x3000ULL, kIODirectionInOut);
    IOMemoryMap *clkMap = clkDesc ? clkDesc->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(clkDesc);
    if (clkMap && clkMap->getVirtualAddress()) {
        volatile uint32_t *apAhbSet = reinterpret_cast<volatile uint32_t *>(clkMap->getVirtualAddress() + 0x1000U);
        *apAhbSet = (1U << 15);
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(20);
        clkMap->release();
    } else {
        OSSafeReleaseNULL(clkMap);
    }

    IOMemoryDescriptor *desc = IOMemoryDescriptor::withPhysicalAddress(
        kI2cPhysBase, kI2cMapSize, kIODirectionInOut);
    if (!desc) {
        return false;
    }
    IOMemoryMap *map = desc->map(kIOMapInhibitCache);
    desc->release();
    if (!map || !map->getVirtualAddress()) {
        OSSafeReleaseNULL(map);
        return false;
    }
    gI2cMap = map;
    gI2cVa  = reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress());
    return true;
}

int32_t ocvToPercent(int32_t mv)
{
    constexpr size_t n = sizeof(kOcvTable) / sizeof(kOcvTable[0]);
    if (mv >= kOcvTable[0].mv) {
        return 100;
    }
    if (mv <= kOcvTable[n - 1].mv) {
        return 0;
    }
    for (size_t i = 0; i + 1 < n; ++i) {
        if (mv <= kOcvTable[i].mv && mv >= kOcvTable[i + 1].mv) {
            int32_t dv = kOcvTable[i].mv - kOcvTable[i + 1].mv;
            int32_t dp = kOcvTable[i].pct - kOcvTable[i + 1].pct;
            if (dv <= 0) {
                return kOcvTable[i].pct;
            }
            return kOcvTable[i + 1].pct + ((mv - kOcvTable[i + 1].mv) * dp) / dv;
        }
    }
    return 50;
}

} // namespace

class W201dsBattery : public IOPMPowerSource {
    OSDeclareDefaultStructors(W201dsBattery)

    IOWorkLoop         *fLoop      = nullptr;
    IOTimerEventSource *fTimer     = nullptr;
    bool                fPublished = false;
    uint8_t             fChgAddr   = 0;

    void setNumProp(const char *name, int64_t val)
    {
        if (const OSSymbol *k = OSSymbol::withCString(name)) {
            if (OSNumber *n = OSNumber::withNumber(static_cast<unsigned long long>(val), 32)) {
                setPSProperty(k, n);
                n->release();
            }
            k->release();
        }
    }

    void setBoolProp(const char *name, bool val)
    {
        if (const OSSymbol *k = OSSymbol::withCString(name)) {
            setPSProperty(k, val ? kOSBooleanTrue : kOSBooleanFalse);
            k->release();
        }
    }

    void sampleAndPublish()
    {
        if (!gFguCalibLoaded) {
            loadFguCalibration();
        }
        uint16_t rawV = w201ds_adi_read16(kPmicFguVoltVal);
        uint16_t rawI = w201ds_adi_read16(kPmicFguCurtVal);
        if (rawV == 0xFFFFU || rawV == 0) {
            w201ds_battery_stats[7] = w201ds_battery_stats[7] + 1;
            return;
        }

        int32_t mv = (static_cast<int32_t>(rawV) * 1000) / gFguVol1000mVAdc;
        if (mv < 2800 || mv > 4600) {
            w201ds_battery_stats[7] = w201ds_battery_stats[7] + 1;
            return;
        }
        int32_t ma = 0;
        if (rawI != 0xFFFFU) {
            ma = ((static_cast<int32_t>(rawI) - kFguCurBase) * 1000) / gFguCur1000mAAdc;
        }

        bool extConnected = (ma > 50);
        bool isCharging   = (ma > 50);
        bool fullyCharged = false;

        uint8_t chgReg08 = 0;
        if (fChgAddr != 0 && w201ds_i2c_read8(fChgAddr, 0x08, &chgReg08)) {
            bool pgStat = (chgReg08 & 0x04U) != 0;
            uint8_t chgStat = (chgReg08 >> 3) & 0x03U;
            extConnected = pgStat;
            isCharging   = pgStat && (chgStat == 1U || chgStat == 2U);
            fullyCharged = pgStat && (chgStat == 3U);
        }

        // Compensate IR drop slightly when charging/discharging to stabilize OCV %
        int32_t compMv = mv - (ma * 30) / 1000;
        int32_t pct    = ocvToPercent(compMv);
        if (fullyCharged && pct >= 96) {
            pct = 100;
        }
        if (pct < 1) {
            pct = 1;
        }
        uint32_t rawMah = (kDesignCapacityMah * static_cast<uint32_t>(pct)) / 100U;

        setBatteryInstalled(true);
        setExternalConnected(extConnected);
        setExternalChargeCapable(extConnected);
        setBoolProp("AppleRawExternalConnected", extConnected);
        setIsCharging(isCharging);
        setBoolProp("FullyCharged", fullyCharged);
        setAtCriticalLevel(pct <= 5 && !extConnected);
        setCurrentCapacity(static_cast<unsigned>(pct));
        setMaxCapacity(100);
        setVoltage(static_cast<unsigned>(mv));
        setAmperage(ma);
        setNumProp("InstantAmperage", ma);
        setNumProp("AppleRawCurrentCapacity", rawMah);
        setNumProp("AppleRawMaxCapacity", kDesignCapacityMah);
        setNumProp("NominalChargeCapacity", kDesignCapacityMah);
        setNumProp("DesignCapacity", kDesignCapacityMah);
        setNumProp("Temperature", 2980); // 25.0 C nominal in 0.1K
        setTimeRemaining(0xFFFF);

        if (OSDictionary *adapter = OSDictionary::withCapacity(4)) {
            uint32_t fam = extConnected ? 0xE000400AU : 0U;
            if (OSNumber *fn = OSNumber::withNumber(fam, 32)) {
                adapter->setObject(kIOPMPSAdapterDetailsFamilyKey, fn);
                fn->release();
            }
            if (extConnected) {
                if (OSNumber *w = OSNumber::withNumber(18ULL, 32)) {
                    adapter->setObject(kIOPMPSAdapterDetailsWattsKey, w);
                    w->release();
                }
                if (OSNumber *v = OSNumber::withNumber(5000ULL, 32)) {
                    adapter->setObject(kIOPMPSAdapterDetailsVoltage, v);
                    v->release();
                }
                if (OSNumber *a = OSNumber::withNumber(2100ULL, 32)) {
                    adapter->setObject(kIOPMPSAdapterDetailsAmperageKey, a);
                    a->release();
                }
            }
            if (const OSSymbol *k = OSSymbol::withCString(kIOPMPSAdapterDetailsKey)) {
                setPSProperty(k, adapter);
                k->release();
            }
            adapter->release();
        }

        w201ds_battery_stats[1] = pct;
        w201ds_battery_stats[2] = mv;
        w201ds_battery_stats[3] = ma;
        w201ds_battery_stats[4] = (extConnected ? 1 : 0) | (isCharging ? 2 : 0) | (fullyCharged ? 4 : 0);
        w201ds_battery_stats[5] = w201ds_battery_stats[5] + 1;

        if (!fPublished) {
            fPublished = true;
            registerService();
            w201ds_battery_stats[0] = 4;
            printf("W201DS Battery: published IOPMPowerSource pct=%d%% vbat=%dmV cur=%dmA ext=%d chg=%d (ic=0x%02x)\n",
                   pct, mv, ma, extConnected ? 1 : 0, isCharging ? 1 : 0, fChgAddr);
        }
        updateStatus();
    }

    static void onTimer(OSObject *owner, IOTimerEventSource *)
    {
        if (W201dsBattery *self = OSDynamicCast(W201dsBattery, owner)) {
            self->sampleAndPublish();
            if (self->fTimer) {
                self->fTimer->setTimeoutMS(10000);
            }
        }
    }

public:
    bool start(IOService *provider) override
    {
        if (!IOPMPowerSource::start(provider)) {
            return false;
        }
        // Only probe AP-AHB I2C6 (0x222a0000) when explicitly enabled (w201ds-i2c=1)
        // because U-Boot leaves AP-AHB I2C6 clock gated off (reading 0x222a0014 causes ESR 0x96000010).
        // Pure UMP9620 ADI (0x64400000) is always clocked and provides live VBAT, CURT, and %.
        uint32_t useI2c = 0;
        if (PE_parse_boot_argn("w201ds-i2c", &useI2c, sizeof(useI2c)) && useI2c == 1) {
            uint8_t reg0b = 0;
            if (w201ds_i2c_read8(kSgm41513Addr, 0x0B, &reg0b)) {
                fChgAddr = kSgm41513Addr;
            } else if (w201ds_i2c_read8(kBq2560xAddr, 0x0B, &reg0b)) {
                fChgAddr = kBq2560xAddr;
            }
        }

        fLoop = IOWorkLoop::workLoop();
        if (!fLoop) {
            return false;
        }
        fTimer = IOTimerEventSource::timerEventSource(this, &W201dsBattery::onTimer);
        if (!fTimer || fLoop->addEventSource(fTimer) != kIOReturnSuccess) {
            return false;
        }
        sampleAndPublish();
        fTimer->setTimeoutMS(10000);
        return true;
    }

    void stop(IOService *provider) override
    {
        if (fTimer) {
            fTimer->cancelTimeout();
            if (fLoop) {
                fLoop->removeEventSource(fTimer);
            }
            OSSafeReleaseNULL(fTimer);
        }
        OSSafeReleaseNULL(fLoop);
        IOPMPowerSource::stop(provider);
    }
};

OSDefineMetaClassAndStructors(W201dsBattery, IOPMPowerSource)

namespace {

void batteryWorker(void *, wait_result_t)
{
    IOSleep(1500);
    if (!w201ds_adi_init()) {
        w201ds_battery_stats[0] = -1;
        printf("W201DS Battery: ADI map failed\n");
        thread_terminate(current_thread());
        return;
    }
    w201ds_battery_stats[0] = 1;

    // Critical: without disabling the UMP9620 PMIC watchdog the SoC is reset
    // every ~4 min, before WindowServer reaches its first Metal swap.
    // w201ds-pmic-wdt-test=2 used to do this but had to be dropped to fit
    // w201ds-touch=1 within the 608-char boot-args budget, so default to it.
    uint32_t wdtTest = 2;
    PE_parse_boot_argn("w201ds-pmic-wdt-test", &wdtTest, sizeof(wdtTest));
    w201ds_pmic_wdt_test(wdtTest);

    IOService *platform = IOService::getPlatform();
    if (!platform) {
        w201ds_battery_stats[0] = -2;
        thread_terminate(current_thread());
        return;
    }

    W201dsBattery *bat = OSTypeAlloc(W201dsBattery);
    if (!bat || !bat->init()) {
        OSSafeReleaseNULL(bat);
        w201ds_battery_stats[0] = -3;
        thread_terminate(current_thread());
        return;
    }
    bat->setName("W201dsBattery");
    if (!bat->attach(platform) || !bat->start(platform)) {
        bat->detach(platform);
        bat->release();
        w201ds_battery_stats[0] = -4;
        printf("W201DS Battery: attach/start failed\n");
        thread_terminate(current_thread());
        return;
    }
    thread_terminate(current_thread());
}

} // namespace

extern "C" bool w201ds_adi_init(void)
{
    if (gAdiVa) {
        return true;
    }
    if (!gAdiLock) {
        gAdiLock = IOLockAlloc();
    }
    IOMemoryDescriptor *desc = IOMemoryDescriptor::withPhysicalAddress(
        kAdiPhysBase, kAdiMapSize, kIODirectionInOut);
    if (!desc) {
        return false;
    }
    IOMemoryMap *map = desc->map(kIOMapInhibitCache);
    desc->release();
    if (!map || !map->getVirtualAddress()) {
        OSSafeReleaseNULL(map);
        return false;
    }
    gAdiMap = map;
    gAdiVa  = reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress());
    return true;
}

extern "C" uint16_t w201ds_adi_read16(uint16_t reg)
{
    if (!gAdiVa && !w201ds_adi_init()) {
        return 0xFFFFU;
    }
    if (gAdiLock) {
        IOLockLock(gAdiLock);
    }
    uint16_t v = adiReadUnlocked(reg);
    if (gAdiLock) {
        IOLockUnlock(gAdiLock);
    }
    return v;
}

extern "C" void w201ds_adi_write16(uint16_t reg, uint16_t val)
{
    if (!gAdiVa && !w201ds_adi_init()) {
        return;
    }
    if (gAdiLock) {
        IOLockLock(gAdiLock);
    }
    adiWriteUnlocked(reg, val);
    if (gAdiLock) {
        IOLockUnlock(gAdiLock);
    }
}

extern "C" void w201ds_pmic_wdt_test(uint32_t mode)
{
    if (!gAdiVa && !w201ds_adi_init()) {
        printf("W201DS PMIC WDT test: ADI init failed\n");
        return;
    }

    uint16_t lock0 = w201ds_adi_read16(kPmicWdtLock);
    uint16_t ctrl0 = w201ds_adi_read16(kPmicWdtCtrl);
    uint16_t loadLow0 = w201ds_adi_read16(kPmicWdtLoadLow);
    uint16_t loadHigh0 = w201ds_adi_read16(kPmicWdtLoadHigh);
    uint16_t intRaw0 = w201ds_adi_read16(kPmicWdtIntRaw);
    uint16_t module0 = w201ds_adi_read16(kPmicModuleEn0);
    uint16_t rtc0 = w201ds_adi_read16(kPmicRtcClkEn0);
    printf("W201DS PMIC WDT test: mode=%u lock=%04x ctrl=%04x load=%04x%04x int=%04x mod=%04x rtc=%04x\n",
        (unsigned)mode,
        (unsigned)lock0,
        (unsigned)ctrl0,
        (unsigned)loadHigh0,
        (unsigned)loadLow0,
        (unsigned)intRaw0,
        (unsigned)module0,
        (unsigned)rtc0);

    if (mode < 2) {
        return;
    }

    w201ds_adi_write16(kPmicWdtLock, 0xE551U);
    w201ds_adi_write16(kPmicWdtCtrl, (uint16_t)(ctrl0 & ~0x000BU));
    w201ds_adi_write16(kPmicWdtIntClr, 0x0009U);
    w201ds_adi_write16(kPmicWdtLock, 0x0000U);

    uint16_t ctrl1 = w201ds_adi_read16(kPmicWdtCtrl);
    uint16_t intRaw1 = w201ds_adi_read16(kPmicWdtIntRaw);
    uint16_t lock1 = w201ds_adi_read16(kPmicWdtLock);
    printf("W201DS PMIC WDT test: disabled ctrl=%04x int=%04x lock=%04x\n",
        (unsigned)ctrl1,
        (unsigned)intRaw1,
        (unsigned)lock1);
}

extern "C" void w201ds_pmic_poweroff(void)
{
    if (!gAdiVa) {
        return;
    }
    // Silicon-verified UMP9620 ADI power-down (uboot_a 0x7b2f4)
    adiWriteUnlocked(kPmicPwrWrProt, 0x6E7FU);
    for (uint32_t i = 0; i < 2000; ++i) {
        uint16_t s = adiReadUnlocked(kPmicPwrWrProt);
        if ((s & 0x8000U) == 0) {
            break;
        }
        IODelay(10);
    }
    adiWriteUnlocked(kPmicPowerPdHw, 0x0001U);
    for (;;) {
        __asm__ volatile("wfi");
    }
}

extern "C" void w201ds_pmic_reboot(void)
{
    if (!gAdiVa) {
        return;
    }
    // Silicon-verified UMP9620 ADI WDT hardware reset (uboot_a 0x927cc)
    adiWriteUnlocked(kPmicWdtLock, 0xE551U);
    adiWriteUnlocked(kPmicWdtLoadHigh, 0x0000U);
    adiWriteUnlocked(kPmicWdtLoadLow, 0x0020U);
    uint16_t ctrl = adiReadUnlocked(kPmicWdtCtrl);
    adiWriteUnlocked(kPmicWdtCtrl, static_cast<uint16_t>(ctrl | 0x000AU));
    for (;;) {
        __asm__ volatile("wfi");
    }
}

extern "C" bool w201ds_i2c_read8(uint8_t slave7, uint8_t reg, uint8_t *out)
{
    if (!out || !ensureI2cMapped()) {
        return false;
    }
    if (gI2cLock) {
        IOLockLock(gI2cLock);
    }
    bool ok = false;
    uint32_t st = mmioRead32(gI2cVa, kI2cStatus);
    if (st & 0x02U) {
        mmioWrite32(gI2cVa, kI2cAddrRst, 1U);
        IODelay(10);
        mmioWrite32(gI2cVa, kI2cStatus, st & ~0x02U);
    }
    uint32_t cmd = (static_cast<uint32_t>(slave7) << 10) | (static_cast<uint32_t>(reg) << 2);
    mmioWrite32(gI2cVa, kI2cArmRdCmd, cmd);
    for (uint32_t t = 0; t < 1000; ++t) {
        uint32_t d = mmioRead32(gI2cVa, kI2cArmRdData);
        if ((d & (1U << 31)) == 0) {
            if ((mmioRead32(gI2cVa, kI2cStatus) & 0x02U) == 0) {
                *out = static_cast<uint8_t>(d & 0xFFU);
                ok = true;
            }
            break;
        }
        IODelay(1);
    }
    if (!ok) {
        mmioWrite32(gI2cVa, kI2cAddrRst, 1U);
        IODelay(10);
    }
    if (gI2cLock) {
        IOLockUnlock(gI2cLock);
    }
    return ok;
}

extern "C" bool w201ds_i2c_write8(uint8_t slave7, uint8_t reg, uint8_t val)
{
    if (!ensureI2cMapped()) {
        return false;
    }
    if (gI2cLock) {
        IOLockLock(gI2cLock);
    }
    bool ok = false;
    uint32_t st = mmioRead32(gI2cVa, kI2cStatus);
    if (st & 0x02U) {
        mmioWrite32(gI2cVa, kI2cAddrRst, 1U);
        IODelay(10);
        mmioWrite32(gI2cVa, kI2cStatus, st & ~0x02U);
    }
    uint32_t cmd = (static_cast<uint32_t>(slave7) << 10) | (static_cast<uint32_t>(reg) << 2);
    mmioWrite32(gI2cVa, kI2cArmCmdWr, cmd);
    mmioWrite32(gI2cVa, kI2cArmDatWr, val);
    IODelay(1000);
    if ((mmioRead32(gI2cVa, kI2cArmDebug1) & (1U << 6)) == 0 &&
        (mmioRead32(gI2cVa, kI2cStatus) & 0x02U) == 0) {
        ok = true;
    } else {
        mmioWrite32(gI2cVa, kI2cAddrRst, 1U);
        IODelay(10);
    }
    if (gI2cLock) {
        IOLockUnlock(gI2cLock);
    }
    return ok;
}

extern "C" void w201ds_battery_probe(void)
{
    uint32_t enabled = 1;
    if (PE_parse_boot_argn("w201ds-battery", &enabled, sizeof(enabled)) && enabled == 0) {
        return;
    }
    thread_t th = nullptr;
    if (kernel_thread_start(batteryWorker, nullptr, &th) == KERN_SUCCESS) {
        thread_deallocate(th);
    }
}
