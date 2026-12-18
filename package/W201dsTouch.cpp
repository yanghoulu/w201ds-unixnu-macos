// SPDX-License-Identifier: BSD-2-Clause-Patent
// ZTE W201DS (UMS9620-AB) SPI Touchscreen Driver (sprd,ums9620-spi @ 0x20270000 + Himax HX83102J)
// + Runtime-adopted 26C5035r IOHIDDevice (Absolute Pointer + Display Rotation sync).
//
// Gated by boot-arg `w201ds-touch=1` (0 disables).
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <kern/thread.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/libkern.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <ptrauth.h>
#include <stdint.h>
#include <string.h>

#include "W201dsHidDeviceSlots.h"
#include "W201dsHwBus.h"

extern kmod_info_t g_kernel_kmod_info;

extern "C" {
volatile uint32_t w201ds_touch_stats[16] = {0};
}

namespace {

// DT: /soc/ap-apb ranges=<0 0 0x20200000 0x100000>, spi@70000 -> 0x20270000
constexpr uint64_t kSpiPhysBase        = 0x20270000ULL;
constexpr uint64_t kSpiMapSize         = 0x00001000ULL;

// Unisoc sprd,sc9860-spi / ums9620-spi register offsets (drivers/spi/spi-sprd.c)
constexpr uint32_t kSpiTxd             = 0x00U;
constexpr uint32_t kSpiClkd            = 0x04U;
constexpr uint32_t kSpiCtl0            = 0x08U;
constexpr uint32_t kSpiCtl1            = 0x0CU;
constexpr uint32_t kSpiCtl2            = 0x10U;
constexpr uint32_t kSpiCtl3            = 0x14U;
constexpr uint32_t kSpiCtl5            = 0x1CU;
constexpr uint32_t kSpiIntClr          = 0x24U;
constexpr uint32_t kSpiIntRawSts       = 0x28U;
constexpr uint32_t kSpiSts2            = 0x34U;
constexpr uint32_t kSpiFifoRst         = 0x48U;
constexpr uint32_t kSpiCtl7            = 0x4CU;
constexpr uint32_t kSpiCtl8            = 0x54U;
constexpr uint32_t kSpiCtl9            = 0x58U;
constexpr uint32_t kSpiCtl10           = 0x5CU;
constexpr uint32_t kSpiCtl11           = 0x60U;
constexpr uint32_t kSpiCtl12           = 0x64U;
constexpr uint32_t kSpiCtl6            = 0x40U;

constexpr uint32_t kSpiIntTxEnd        = (1U << 8);
constexpr uint32_t kSpiIntRxEnd        = (1U << 9);
constexpr uint32_t kSpiStsBusy         = (1U << 8);
constexpr uint32_t kSpiFifoBytes       = 32U;
constexpr uint32_t kSpiIntEn           = 0x20U;
constexpr uint32_t kSpiPollIters       = 20000U;   // 20 ms per wait (was 200 ms)

// Native panel resolution from DT (himax,panel-coords = 0..1199 x 0..1919)
constexpr uint16_t kPanelMaxX          = 1199U;
constexpr uint16_t kPanelMaxY          = 1919U;

constexpr uint16_t kMetaClassBaseDiv   = 0xCDA1U; // "_ZTV15OSMetaClassBase"
constexpr unsigned kSlotGetMetaClass   = 7U;      // 0xfffc
constexpr unsigned kSlotHandleStart    = 272U;    // 0xfd21
constexpr unsigned kSlotHandleStop     = 273U;    // 0xa730
constexpr unsigned kSlotNewTransport   = 275U;    // 0x6be3
constexpr unsigned kSlotNewMfg         = 276U;    // 0x86ed
constexpr unsigned kSlotNewProduct     = 277U;    // 0x4f55
constexpr unsigned kSlotNewVendorId    = 278U;    // 0x4897
constexpr unsigned kSlotNewProductId   = 279U;    // 0x01c8
constexpr unsigned kSlotNewReportDesc  = 284U;    // 0x3f76 (pure virtual)
constexpr unsigned kSlotHandleReport   = 285U;    // 0xd548
constexpr unsigned kSlotGetReport      = 286U;    // 0x9296

// Standard macOS-compatible Absolute Pointer HID Report Descriptor:
// Report ID 1: 1 byte buttons (bit 0 = left click / tip), uint16 X (0..1199), uint16 Y (0..1919)
static const uint8_t kTouchReportDesc[] = {
    0x05, 0x01,       // Usage Page (Generic Desktop)
    0x09, 0x02,       // Usage (Mouse)
    0xA1, 0x01,       // Collection (Application)
    0x85, 0x01,       //   Report ID (1)
    0x09, 0x01,       //   Usage (Pointer)
    0xA1, 0x00,       //   Collection (Physical)
    0x05, 0x09,       //     Usage Page (Button)
    0x19, 0x01,       //     Usage Minimum (Button 1)
    0x29, 0x01,       //     Usage Maximum (Button 1)
    0x15, 0x00,       //     Logical Minimum (0)
    0x25, 0x01,       //     Logical Maximum (1)
    0x75, 0x01,       //     Report Size (1)
    0x95, 0x01,       //     Report Count (1)
    0x81, 0x02,       //     Input (Data,Var,Abs)
    0x75, 0x07,       //     Report Size (7)
    0x95, 0x01,       //     Report Count (1)
    0x81, 0x03,       //     Input (Const,Var,Abs)
    0x05, 0x01,       //     Usage Page (Generic Desktop)
    0x09, 0x30,       //     Usage (X)
    0x15, 0x00,       //     Logical Minimum (0)
    0x26, 0xAF, 0x04, //     Logical Maximum (1199)
    0x75, 0x10,       //     Report Size (16)
    0x95, 0x01,       //     Report Count (1)
    0x81, 0x02,       //     Input (Data,Var,Abs)
    0x09, 0x31,       //     Usage (Y)
    0x15, 0x00,       //     Logical Minimum (0)
    0x26, 0x7F, 0x07, //     Logical Maximum (1919)
    0x75, 0x10,       //     Report Size (16)
    0x95, 0x01,       //     Report Count (1)
    0x81, 0x02,       //     Input (Data,Var,Abs)
    0xC0,             //   End Collection
    0xC0,             // End Collection
};

struct __attribute__((packed)) PointerReport {
    uint8_t  reportId;
    uint8_t  buttons;
    uint16_t x;
    uint16_t y;
};

struct W201dsHidObj {
    uint8_t familyStorage[W201DS_HID_INSTANCE_SIZE];
};

class W201dsHidMetaClass final : public OSMetaClass {
public:
    static void *operator new(size_t, void *p) noexcept { return p; }
    W201dsHidMetaClass(const char *name, const OSMetaClass *superClass, unsigned int size)
        : OSMetaClass(name, superClass, size) {}
    OSObject *alloc() const override { return nullptr; }
};

alignas(W201dsHidMetaClass) unsigned char gHidMetaStorage[sizeof(W201dsHidMetaClass)];
const OSMetaClass       *gHidMeta       = nullptr;
const volatile uint64_t *gLiveHidVtable = nullptr;
uint64_t                 gAdoptedHidVtable[W201DS_HID_SLOT_COUNT];
W201dsHidObj            *gHidDevice     = nullptr;

IOMemoryMap      *gSpiMap = nullptr;
volatile uint8_t *gSpiVa  = nullptr;

inline void spiWr(uint32_t off, uint32_t v)
{
    *reinterpret_cast<volatile uint32_t *>(gSpiVa + off) = v;
    __asm__ volatile("dsb sy" ::: "memory");
}

inline uint32_t spiRd(uint32_t off)
{
    uint32_t v = *reinterpret_cast<volatile uint32_t *>(gSpiVa + off);
    __asm__ volatile("dsb sy" ::: "memory");
    return v;
}

bool canonicalKernelVa(uintptr_t addr)
{
    return (addr >> 48) == 0xFFFFULL && (addr & 1U) == 0;
}

const OSMetaClass *findMetaClass(const char *name)
{
    const OSSymbol *sym = OSSymbol::withCString(name);
    if (!sym) {
        return nullptr;
    }
    const OSMetaClass *meta = OSMetaClass::getMetaClassWithName(sym);
    sym->release();
    return meta;
}

template <typename Fn>
Fn hidFamilySlot(unsigned slot)
{
    const volatile uint64_t *entryPtr = &gLiveHidVtable[slot];
    uintptr_t signedEntry = (uintptr_t)entryPtr[0];
    uint16_t div = w201ds_hid_slot_diversity[slot];
    void *resigned = ptrauth_auth_and_resign(
        (void *)signedEntry,
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator((void *)(uintptr_t)entryPtr, div),
        ptrauth_key_function_pointer,
        0);
    return reinterpret_cast<Fn>(resigned);
}

void installHidOverride(unsigned slot, void *fn)
{
    uint16_t div = w201ds_hid_slot_diversity[slot];
    void *raw = ptrauth_strip(fn, ptrauth_key_function_pointer);
    void *signedPtr = ptrauth_sign_unauthenticated(
        raw,
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator((void *)&gAdoptedHidVtable[slot], div));
    gAdoptedHidVtable[slot] = (uint64_t)(uintptr_t)signedPtr;
}

const OSMetaClass *hid_getMetaClass(const void *) { return gHidMeta; }
bool hid_handleStart(void *, IOService *) { return true; }
void hid_handleStop(void *, IOService *) {}
OSString *hid_newTransport(const void *) { return OSString::withCString("SPI"); }
OSString *hid_newManufacturer(const void *) { return OSString::withCString("Himax"); }
OSString *hid_newProduct(const void *) { return OSString::withCString("W201DS HX83102J Touch"); }
OSNumber *hid_newVendorId(const void *) { return OSNumber::withNumber(0x27C6ULL, 32); }
OSNumber *hid_newProductId(const void *) { return OSNumber::withNumber(0x8310ULL, 32); }

IOReturn hid_newReportDescriptor(const void *, IOMemoryDescriptor **desc)
{
    if (!desc) {
        return kIOReturnBadArgument;
    }
    IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::withBytes(
        kTouchReportDesc, sizeof(kTouchReportDesc), kIODirectionNone);
    if (!buf) {
        return kIOReturnNoMemory;
    }
    *desc = buf;
    return kIOReturnSuccess;
}

IOReturn hid_getReport(void *, IOMemoryDescriptor *, uint32_t, uint32_t)
{
    return kIOReturnUnsupported;
}

void dispatchPointerReport(bool pressed, uint16_t rawX, uint16_t rawY)
{
    if (!gHidDevice || !gLiveHidVtable) {
        return;
    }
    if (rawX > kPanelMaxX) rawX = kPanelMaxX;
    if (rawY > kPanelMaxY) rawY = kPanelMaxY;

    // Apply GopDisplay rotation transform (bit 0 = flipH, bit 1 = flipV, bit 2 = transpose)
    uint32_t rot = w201ds_display_rot_flags;
    uint32_t x = rawX;
    uint32_t y = rawY;
    if (rot & 1U) x = kPanelMaxX - x;
    if (rot & 2U) y = kPanelMaxY - y;
    if (rot & 4U) {
        // Scale swapped axes into logical 0..1199 x 0..1919 HID range
        uint32_t nx = (y * kPanelMaxX) / kPanelMaxY;
        uint32_t ny = (x * kPanelMaxY) / kPanelMaxX;
        x = nx;
        y = ny;
    }

    PointerReport rep = {static_cast<uint8_t>(1U), static_cast<uint8_t>(pressed ? 1U : 0U),
                         static_cast<uint16_t>(x), static_cast<uint16_t>(y)};
    IOBufferMemoryDescriptor *mem = IOBufferMemoryDescriptor::withBytes(&rep, sizeof(rep), kIODirectionNone);
    if (!mem) {
        return;
    }
    typedef IOReturn (*HandleReportFn)(void *, IOMemoryDescriptor *, uint32_t, uint32_t);
    HandleReportFn fn = hidFamilySlot<HandleReportFn>(kSlotHandleReport);
    fn(gHidDevice, mem, 0U /* kIOHIDReportTypeInput */, 0U);
    mem->release();
    w201ds_touch_stats[5] = w201ds_touch_stats[5] + 1;
}

// Unisoc SPI PIO 8-bit full-duplex transfer, following Linux
// drivers/spi/spi-sprd.c sprd_spi_txrx_bufs (the previous STS2 FIFO-bit guess
// never completed). Registers: CTL0=0x8 CTL1=0xc CTL5=0x1c CTL7=0x4c
// CTL8=0x54 CTL9=0x58 INT_CLR=0x24 INT_RAW_STS=0x28 STS2=0x34 FIFO_RST=0x48.
bool sprdSpiXfer(const uint8_t *tx, uint8_t *rx, uint32_t len)
{
    if (!gSpiVa || len == 0 || len > 256) {
        return false;
    }
    volatile uint8_t *txd = gSpiVa + kSpiTxd;

    // himax sets spi->mode = SPI_MODE_3 (CPOL=1 CPHA=1).  sprd_spi_init_hw
    // maps SPI_CPHA -> NG_RX (bit0), SPI_CPOL -> SCK_REV (bit13).
    uint32_t ctl0 = spiRd(kSpiCtl0);
    static bool beforeLogged;
    if (!beforeLogged) {
        beforeLogged = true;
        printf("W201DS Touch: SPI ctl0 before=%08x\n", ctl0);
    }
    ctl0 &= ~((1U << 13) | (1U << 1) | (1U << 0));  // SCK_REV/NG_TX/NG_RX
    ctl0 |= (1U << 13) | (1U << 0);                 // CPOL=1, CPHA=1 (MODE_3)
    ctl0 &= ~(0x1FU << 2);                           // CHNL_LEN
    ctl0 |= (8U << 2);                               // 8 bits per word
    // Match Linux: spi_setup's set_cs(deassert) sets CSN_MASK=0xF, then the
    // transfer's set_cs(assert) clears ONLY CS0_VALID (bit 8) -> 0xE00 field.
    static bool altCsHigh;
    ctl0 |= (0xFU << 8);                             // CSN_MASK
    if (altCsHigh) {
        ctl0 |= (1U << 8);                           // fallback CS polarity
    } else {
        ctl0 &= ~(1U << 8);                          // CS0_VALID=0 -> CS low
    }
    spiWr(kSpiCtl0, ctl0);

    uint32_t ctl7 = spiRd(kSpiCtl7);
    ctl7 &= ~(0x7U << 3);                            // SPI 4-wire mode
    ctl7 &= ~(1U << 15);                             // no dual data line
    spiWr(kSpiCtl7, ctl7);
    spiWr(kSpiCtl5, 9U);                             // vendor default itvl_num=9
    spiWr(kSpiFifoRst, 1U);
    spiWr(kSpiFifoRst, 0U);
    spiWr(kSpiClkd, 9U);                             // 192 MHz/(2*10)=9.6 MHz
    // Raw status was 0x8a (bits 1/3/7) even BEFORE any transfer; Linux only
    // clears bits 8/9.  Clear ALL raw flags and make sure interrupts are off.
    spiWr(kSpiIntClr, 0xFFFFFFFFU);
    spiWr(kSpiIntEn, 0U);

    uint32_t ctl1 = spiRd(kSpiCtl1);
    ctl1 &= ~0x3000U;
    ctl1 |= 0x2000U | (rx ? 0x1000U : 0U);           // vendor: TX only / TX+RX both
    ctl1 |= 0xC000U;                                  // vendor default DO_STAY=LASTBIT
    spiWr(kSpiCtl1, ctl1);
    spiWr(kSpiCtl6, 0x208U);                          // vendor default TX FIFO thresholds
    spiWr(kSpiCtl3, 0x208U);                          // vendor default RX FIFO thresholds
    IODelay(10);
    uint32_t ctl2 = spiRd(kSpiCtl2);
    if (ctl2 & (1U << 6)) {                          // make sure PIO, not DMA
        spiWr(kSpiCtl2, ctl2 & ~(1U << 6));
    }

    static bool logged;
    if (!logged) {
        logged = true;
        printf("W201DS Touch: SPI init ctl0=%08x ctl1=%08x ctl2=%08x ctl7=%08x ctl12=%08x ctl5=%u clkd=%u\n",
               spiRd(kSpiCtl0), spiRd(kSpiCtl1), spiRd(kSpiCtl2), spiRd(kSpiCtl7),
               spiRd(kSpiCtl12),
               (unsigned)spiRd(kSpiCtl5), (unsigned)spiRd(kSpiClkd));
    }

    static bool rawLogged;
    if (!rawLogged) {
        rawLogged = true;
        printf("W201DS Touch: SPI raw before tx=%08x sts2=%08x\n",
               spiRd(kSpiIntRawSts), spiRd(kSpiSts2));
        printf("W201DS Touch: SPI regs init");
        for (uint32_t off = 4; off <= 0x7CU; off += 4) {
            printf(" %02x:%08x", off, spiRd(off));
        }
        printf("\n");
    }
    static uint32_t callNo;
    const uint32_t thisCall = ++callNo;
    uint32_t okChunks = 0, nChunks = 0;
    uint32_t lastRaw = 0;
    uint32_t done = 0;
    while (done < len) {
        uint32_t n = len - done;
        if (n > kSpiFifoBytes) n = kSpiFifoBytes;
        ++nChunks;
        uint32_t ctl8 = spiRd(kSpiCtl8);
        ctl8 = (ctl8 & ~0xFU) | ((n >> 16) & 0xFU);
        spiWr(kSpiCtl8, ctl8);
        spiWr(kSpiCtl9, n & 0xFFFFU);
        if (rx) {
            uint32_t ctl10 = spiRd(kSpiCtl10);
            ctl10 = (ctl10 & ~0xFU) | ((n >> 16) & 0xFU);
            spiWr(kSpiCtl10, ctl10);
            spiWr(kSpiCtl11, n & 0xFFFFU);            // vendor: duplex sets RX length
        }
        for (uint32_t i = 0; i < n; ++i) txd[i] = tx ? tx[done + i] : 0U;
        __asm__ volatile("dsb sy" ::: "memory");

        // Vendor sprd_spi_txrx_bufs: duplex waits for RX_END (bit 9), TX-only
        // waits for TX_END (bit 8).  Mainline only waits TX_END.
        uint32_t wantMask = rx ? (kSpiIntTxEnd | kSpiIntRxEnd) : kSpiIntTxEnd;
        bool ended = false;
        for (uint32_t g = 0; g < kSpiPollIters; ++g) {
            if (spiRd(kSpiIntRawSts) & wantMask) {
                ended = true;
                break;
            }
            IODelay(1);
        }
        if (!ended) {
            // Linux only does this for 3-wire/dual line transfers.  UMS9620
            // maybe needs the request kick even in 4-wire mode: try it.
            spiWr(kSpiCtl12, 0x2U);                  // SPRD_SPI_SW_TX_REQ
            __asm__ volatile("dsb sy" ::: "memory");
            for (uint32_t g = 0; g < kSpiPollIters; ++g) {
                if (spiRd(kSpiIntRawSts) & wantMask) {
                    ended = true;
                    break;
                }
                IODelay(1);
            }
        }
        if (!ended) {
            // Fallback: try the opposite CS level (toggle CTL0 bit8).
            uint32_t c0 = spiRd(kSpiCtl0);
            uint32_t flipped = c0 ^ (1U << 8);
            spiWr(kSpiCtl0, flipped);
            __asm__ volatile("dsb sy" ::: "memory");
            for (uint32_t g = 0; g < kSpiPollIters; ++g) {
                if (spiRd(kSpiIntRawSts) & wantMask) {
                    ended = true;
                    break;
                }
                IODelay(1);
            }
            if (ended) {
                altCsHigh = (flipped & (1U << 8)) != 0;
                static bool csLogged;
                if (!csLogged) {
                    csLogged = true;
                    printf("W201DS Touch: CS polarity fallback worked altcs=%d\n", altCsHigh ? 1 : 0);
                }
            } else {
                spiWr(kSpiCtl0, c0);
            }
        }
        if (ended) {
            ++okChunks;
            lastRaw = spiRd(kSpiIntRawSts);
            static bool okLogged[2];
            if (!okLogged[rx ? 1 : 0]) {
                okLogged[rx ? 1 : 0] = true;
                uint32_t rawNow = lastRaw;
                printf("W201DS Touch: SPI %s success raw=%08x (%s)\n",
                       rx ? "duplex" : "tx-only", rawNow,
                       (rawNow & kSpiIntRxEnd) ?
                       ((rawNow & kSpiIntTxEnd) ? "TX|RX" : "RX") : "TX");
            }
            if (rx && !(lastRaw & kSpiIntRxEnd)) {
                // TX_END only: wait for the RX_END that should follow in a
                // duplex transfer before trusting the RX FIFO.
                uint32_t waited = 0;
                for (; waited < kSpiPollIters; ++waited) {
                    if (spiRd(kSpiIntRawSts) & kSpiIntRxEnd) break;
                    IODelay(1);
                }
                static uint32_t lateCount, lateOk;
                ++lateCount;
                if (waited < kSpiPollIters) ++lateOk;
                if (lateCount <= 4 || lateCount == 10)
                    printf("W201DS Touch: duplex TX_END->RX_END wait#%u okN=%u %s us=%u raw=%08x\n",
                           lateCount, lateOk, (waited < kSpiPollIters) ? "ok" : "no",
                           waited, spiRd(kSpiIntRawSts));
            }
        }
        if (!ended) {
            static bool timeoutLogged[2];
            if (!timeoutLogged[rx ? 1 : 0]) {
                timeoutLogged[rx ? 1 : 0] = true;
                printf("W201DS Touch: SPI %s timeout after kick want=%08x sts2=%08x raw=%08x ctl0=%08x ctl1=%08x ctl12=%08x\n",
                       rx ? "duplex" : "tx-only", wantMask,
                       spiRd(kSpiSts2), spiRd(kSpiIntRawSts),
                       spiRd(kSpiCtl0), spiRd(kSpiCtl1), spiRd(kSpiCtl12));
                printf("W201DS Touch: SPI regs timeout");
                for (uint32_t off = 4; off <= 0x7CU; off += 4) {
                    printf(" %02x:%08x", off, spiRd(off));
                }
                printf("\n");
            }
            // Optimistic path: TX_END never asserts here, but still read TXD
            // and continue; maybe the bytes have shifted anyway.
        }
        for (uint32_t g = 0; g < kSpiPollIters && (spiRd(kSpiSts2) & kSpiStsBusy); ++g) {
            IODelay(1);
        }
        spiWr(kSpiIntClr, kSpiIntTxEnd | kSpiIntRxEnd);
        if (rx) {
            for (uint32_t i = 0; i < n; ++i) rx[done + i] = txd[i];
        }
        done += n;
    }

    ctl1 = spiRd(kSpiCtl1);
    ctl1 &= ~0x3000U;                                // sprd_spi_enter_idle
    spiWr(kSpiCtl1, ctl1);
    ctl0 = spiRd(kSpiCtl0);
    ctl0 |= (0xFU << 8);                             // CS high
    spiWr(kSpiCtl0, ctl0);
    if (thisCall <= 80) {
        if (rx && len >= 1) {
            printf("W201DS Touch: SPI call#%u len=%u rx=1 ok=%u/%u raw=%08x rx=",
                   thisCall, (unsigned)len, (unsigned)okChunks, (unsigned)nChunks, lastRaw);
            for (uint32_t i = 0; i < len && i < 16; ++i) printf("%02x ", rx[i]);
            printf("| tx=");
            for (uint32_t i = 0; i < len && i < 16; ++i) printf("%02x ", tx ? tx[i] : 0);
            if (len >= 7) {
                uint32_t v2 = (uint32_t)rx[2] | ((uint32_t)rx[3] << 8) |
                              ((uint32_t)rx[4] << 16) | ((uint32_t)rx[5] << 24);
                uint32_t v3 = (uint32_t)rx[3] | ((uint32_t)rx[4] << 8) |
                              ((uint32_t)rx[5] << 16) | ((uint32_t)rx[6] << 24);
                printf("| cand32@2=%08x @3=%08x", v2, v3);
            }
            printf("\n");
        } else {
            printf("W201DS Touch: SPI call#%u len=%u rx=%d ok=%u/%u raw=%08x\n",
                   thisCall, (unsigned)len, rx ? 1 : 0,
                   (unsigned)okChunks, (unsigned)nChunks, lastRaw);
        }
    }
    return done == len;
}

// Himax HX83102J SPI bus read: [0xF3, reg, 0x00, data...]
bool himaxBusRead(uint8_t reg, uint8_t *out, uint32_t len)
{
    if (len == 0 || len > 132) {
        return false;
    }
    uint8_t tx[136] = {0};
    uint8_t rx[136] = {0};
    tx[0] = 0xF3U;
    tx[1] = reg;
    tx[2] = 0x00U;
    if (!sprdSpiXfer(tx, rx, len + 3U)) {
        return false;
    }
    memcpy(out, rx + 3, len);
    return true;
}

bool himaxBusWrite(uint8_t reg, const uint8_t *data, uint32_t len)
{
    if (len > 16) {
        return false;
    }
    uint8_t tx[20] = {0};
    tx[0] = 0xF2U;
    tx[1] = reg;
    if (len) {
        memcpy(tx + 2, data, len);
    }
    return sprdSpiXfer(tx, nullptr, len + 2U);
}

uint32_t himaxReadAhb32(uint32_t addr)
{
    uint8_t abuf[4] = {
        static_cast<uint8_t>(addr & 0xFFU),
        static_cast<uint8_t>((addr >> 8) & 0xFFU),
        static_cast<uint8_t>((addr >> 16) & 0xFFU),
        static_cast<uint8_t>((addr >> 24) & 0xFFU),
    };
    uint8_t cmd = 0x00U;
    uint8_t out[4] = {0};
    if (!himaxBusWrite(0x00U, abuf, 4)) {
        return 0;
    }
    // W202DS Linux himax_ic_core.h: PARA_AHB_ACCESS_DIRECTION_READ = 0x00.
    // (0x01 was the write direction; with it the IC ID read was always 0.)
    cmd = 0x00U;
    if (!himaxBusWrite(0x0CU, &cmd, 1)) {
        return 0;
    }
    if (!himaxBusRead(0x08U, out, 4)) {
        return 0;
    }
    return static_cast<uint32_t>(out[0]) | (static_cast<uint32_t>(out[1]) << 8) |
           (static_cast<uint32_t>(out[2]) << 16) | (static_cast<uint32_t>(out[3]) << 24);
}

// W202DS Linux himax_ic_HX83102j.c: hx83102j_burst_enable().
// The register read path always does this before an AHB transfer.
bool himaxBurstEnable(uint8_t autoAdd)
{
    uint8_t v = 0x31U;                      // PARA_AHB_CONTINOUS
    if (!himaxBusWrite(0x13U, &v, 1U)) {    // ADDR_AHB_CONTINOUS
        return false;
    }
    v = static_cast<uint8_t>(0x10U | (autoAdd ? 1U : 0U)); // PARA_AHB_INC4
    return himaxBusWrite(0x0DU, &v, 1U);    // ADDR_AHB_INC4
}

// hx83102j_register_write: one himax_bus_write(ADDR_AHB_ADDRESS_BYTE_0,
// addr, val, len+4) -> [F2 00 addr_le4 data...].
bool himaxWriteAhb32(uint32_t addr, uint32_t value, uint32_t len4)
{
    uint8_t b[8] = {0};
    b[0] = static_cast<uint8_t>(addr & 0xFFU);
    b[1] = static_cast<uint8_t>((addr >> 8) & 0xFFU);
    b[2] = static_cast<uint8_t>((addr >> 16) & 0xFFU);
    b[3] = static_cast<uint8_t>((addr >> 24) & 0xFFU);
    uint32_t n = len4 > 4U ? 4U : len4;
    for (uint32_t i = 0; i < n; ++i) {
        b[4U + i] = static_cast<uint8_t>((value >> (8U * i)) & 0xFFU);
    }
    return himaxBusWrite(0x00U, b, 4U + n);
}

// Condensed version of W202DS Linux hx83102j_chip_detect():
// bus probe (AHB continuous), burst mode setup, ICID read, then FW stop +
// sense_off(password 0x27/0x95) + TCON reset and ICID read again.
uint32_t himaxProbePreamble(void)
{
    uint8_t cont = 0;
    bool ok = himaxBusRead(0x13U, &cont, 1U);
    printf("W201DS Touch: preamble AHB_CONTINOUS ok=%d val=%02x\n", ok ? 1 : 0, cont);
    himaxBurstEnable(0);
    uint32_t id = himaxReadAhb32(0x900000D0U);
    printf("W201DS Touch: preamble ICID before sense_off=%08x\n", id);
    if (id != 0 && id != 0xFFFFFFFFU) {
        return id;
    }

    himaxBurstEnable(0);
    himaxWriteAhb32(0x9000005CU, 0x000000A5U, 4U); // DATA_FW_STOP -> ADDR_CTRL_FW
    uint32_t st = himaxReadAhb32(0x900000A8U);       // ADDR_CS_CENTRAL_STATE
    printf("W201DS Touch: preamble state after FW stop=%08x\n", st);
    for (int i = 0; i < 5; ++i) {
        uint8_t so[2] = {0x27U, 0x95U};             // PARA_SENSE_OFF_0/1
        himaxBusWrite(0x31U, so, 2U);                // ADDR_SENSE_ON_OFF_0
        st = himaxReadAhb32(0x900000A8U);
        printf("W201DS Touch: preamble sense_off try=%d state=%08x\n", i, st);
        if ((st & 0xFFU) == 0x0CU) {
            himaxBurstEnable(0);
            himaxWriteAhb32(0x80020004U, 0U, 4U);   // HX83102J_ADDR_TCON_ON_RST
            IODelay(10000);
            break;
        }
        IODelay(10000);
    }
    id = himaxReadAhb32(0x900000D0U);
    printf("W201DS Touch: preamble ICID after sense_off=%08x\n", id);
    return id;
}

void touchWorker(void *, wait_result_t)
{
    IOSleep(3500);
    w201ds_touch_stats[0] = 1;

    // 1. Resolve IOHIDDevice live metaclass & adopt its 334-slot vtable
    const OSMetaClass *hidMeta = findMetaClass("IOHIDDevice");
    if (!hidMeta) {
        OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");
        hidMeta = findMetaClass("IOHIDDevice");
    }
    if (!hidMeta || hidMeta->getClassSize() != W201DS_HID_INSTANCE_SIZE) {
        printf("W201DS Touch: IOHIDDevice metaclass missing or size mismatch (%p, 0x%x)\n",
               (const void *)hidMeta, hidMeta ? hidMeta->getClassSize() : 0U);
        w201ds_touch_stats[0] = 0xFFFFFFF1U;
        thread_terminate(current_thread());
        return;
    }

    uintptr_t slide          = (uintptr_t)hidMeta - W201DS_HID_METACLASS_VA;
    uintptr_t liveVtableAddr = W201DS_HID_VTABLE_VA + slide;
    uintptr_t c2Addr         = W201DS_HID_C2_VA + slide;
    if ((slide & 0x3FFFULL) != 0 || !canonicalKernelVa(liveVtableAddr) || !canonicalKernelVa(c2Addr)) {
        w201ds_touch_stats[0] = 0xFFFFFFF2U;
        thread_terminate(current_thread());
        return;
    }

    const volatile uint64_t *liveVtable = reinterpret_cast<const volatile uint64_t *>(liveVtableAddr);
    gLiveHidVtable = liveVtable;
    for (unsigned s = 0; s < W201DS_HID_SLOT_COUNT; ++s) {
        uint16_t div = w201ds_hid_slot_diversity[s];
        void *resigned = ptrauth_auth_and_resign(
            (void *)(uintptr_t)liveVtable[s],
            ptrauth_key_function_pointer,
            ptrauth_blend_discriminator((void *)(uintptr_t)&liveVtable[s], div),
            ptrauth_key_function_pointer,
            ptrauth_blend_discriminator((void *)&gAdoptedHidVtable[s], div));
        gAdoptedHidVtable[s] = (uint64_t)(uintptr_t)resigned;
    }

    void *modHandle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    W201dsHidMetaClass *metaObj = new (gHidMetaStorage) W201dsHidMetaClass(
        "W201dsTouchHid", hidMeta, static_cast<unsigned int>(sizeof(W201dsHidObj)));
    OSMetaClass::postModLoad(modHandle);
    gHidMeta = metaObj;

    installHidOverride(kSlotGetMetaClass,  (void *)&hid_getMetaClass);
    installHidOverride(kSlotHandleStart,   (void *)&hid_handleStart);
    installHidOverride(kSlotHandleStop,    (void *)&hid_handleStop);
    installHidOverride(kSlotNewTransport,  (void *)&hid_newTransport);
    installHidOverride(kSlotNewMfg,        (void *)&hid_newManufacturer);
    installHidOverride(kSlotNewProduct,    (void *)&hid_newProduct);
    installHidOverride(kSlotNewVendorId,   (void *)&hid_newVendorId);
    installHidOverride(kSlotNewProductId,  (void *)&hid_newProductId);
    installHidOverride(kSlotNewReportDesc, (void *)&hid_newReportDescriptor);
    installHidOverride(kSlotGetReport,     (void *)&hid_getReport);

    W201dsHidObj *obj = reinterpret_cast<W201dsHidObj *>(OSObject::operator new(sizeof(W201dsHidObj)));
    IOService *resources = IOService::getResourceService();
    if (!obj || !resources) {
        w201ds_touch_stats[0] = 0xFFFFFFF3U;
        thread_terminate(current_thread());
        return;
    }
    memset(obj, 0, sizeof(W201dsHidObj));
    typedef void (*C2Fn)(void *, const OSMetaClass *);
    C2Fn c2 = reinterpret_cast<C2Fn>(
        ptrauth_sign_unauthenticated((void *)c2Addr, ptrauth_key_function_pointer, 0));
    c2(obj, gHidMeta);
    void *signedVptr = ptrauth_sign_unauthenticated(
        (void *)gAdoptedHidVtable,
        ptrauth_key_cxx_vtable_pointer,
        ptrauth_blend_discriminator((void *)obj, kMetaClassBaseDiv));
    memcpy(obj, &signedVptr, sizeof(signedVptr));

    IOService *svc = reinterpret_cast<IOService *>(obj);
    if (!svc->init() || !svc->attach(resources) || !svc->start(resources)) {
        printf("W201DS Touch: IOHIDDevice start failed\n");
        w201ds_touch_stats[0] = 0xFFFFFFF4U;
        thread_terminate(current_thread());
        return;
    }
    gHidDevice = obj;
    w201ds_touch_stats[0] = 2;
    printf("W201DS Touch: IOHIDDevice registered (%p)\n", (void *)obj);

    // 2. Enable AP-APB SPI1 clock gate (0x20100000 + 0x1000 atomic SET bit 6;
    //    DTB clocks = <&apapb-gate CLK_SPI1_EB> where CLK_SPI1_EB = 4; the
    //    ums9620 gate bits are spi0=BIT(5), spi1=BIT(6), spi2=BIT(7)) then map
    //    the DTB-translated SPI @ 0x20270000.  BIT(4) is not an SPI gate.
    IOMemoryDescriptor *clkDesc = IOMemoryDescriptor::withPhysicalAddress(
        0x20100000ULL, 0x3000ULL, kIODirectionInOut);
    IOMemoryMap *clkMap = clkDesc ? clkDesc->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(clkDesc);
    if (clkMap && clkMap->getVirtualAddress()) {
        volatile uint32_t *apApbSet = reinterpret_cast<volatile uint32_t *>(clkMap->getVirtualAddress() + 0x1000U);
        *apApbSet = (1U << 6) | (1U << 19);  // spi1_eb + spi1_lfin_eb
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(20);
        // UMS9620 apapb resets use sprd_sc_reset_ops: assert writes BIT(5)
        // to APAPB base + 0x0004 + 0x1000 (0x20101004), deassert writes BIT(5)
        // to base + 0x0004 + 0x2000 (0x20102004).  A controller left in an
        // unknown bootloader state may never assert TX_END until reset.
        volatile uint32_t *apApbResetSet = reinterpret_cast<volatile uint32_t *>(clkMap->getVirtualAddress() + 0x1004U);
        volatile uint32_t *apApbResetClr = reinterpret_cast<volatile uint32_t *>(clkMap->getVirtualAddress() + 0x2004U);
        *apApbResetSet = (1U << 5);
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(20);
        *apApbResetClr = (1U << 5);
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(100);
        printf("W201DS Touch: SPI1 soft reset done set=%08x clr=%08x\n",
               *apApbResetSet, *apApbResetClr);
        clkMap->release();
    } else {
        OSSafeReleaseNULL(clkMap);
    }

    // 2b. "spi" functional clock = UMS9620 aonapb composite spi1:
    //     divider @ 0x64920000+0x2c4 bits[2:0], mux @ +0x2c8 bits[1:0].
    //     Linux sprd_spi_clk_init does clk_set_parent(spi, source) with
    //     source=TGPLL_192M -> mux index 3.  We had never set this.
    IOMemoryDescriptor *aonDesc = IOMemoryDescriptor::withPhysicalAddress(
        0x64920000ULL, 0x3000ULL, kIODirectionInOut);
    IOMemoryMap *aonMap = aonDesc ? aonDesc->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(aonDesc);
    if (aonMap && aonMap->getVirtualAddress()) {
        volatile uint32_t *aon = reinterpret_cast<volatile uint32_t *>(aonMap->getVirtualAddress());
        uint32_t oldDiv = aon[0x2C4U / 4U], oldMux = aon[0x2C8U / 4U];
        printf("W201DS Touch: SPI1 aon clk before div=%08x mux=%08x\n", oldDiv, oldMux);
        aon[0x2C4U / 4U] = oldDiv & ~0x7U;         // divider value 0 -> /1
        aon[0x2C8U / 4U] = (oldMux & ~0x3U) | 3U;  // parent TGPLL_192M
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(50);
        printf("W201DS Touch: SPI1 aon clk after div=%08x mux=%08x\n",
               aon[0x2C4U / 4U], aon[0x2C8U / 4U]);
        aonMap->release();
    } else {
        OSSafeReleaseNULL(aonMap);
        printf("W201DS Touch: SPI1 aon clk map failed\n");
    }

    IOMemoryDescriptor *sDesc = IOMemoryDescriptor::withPhysicalAddress(
        kSpiPhysBase, kSpiMapSize, kIODirectionInOut);
    gSpiMap = sDesc ? sDesc->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(sDesc);
    if (!gSpiMap || !gSpiMap->getVirtualAddress()) {
        printf("W201DS Touch: SPI map @ 0x%llx failed\n", (unsigned long long)kSpiPhysBase);
        thread_terminate(current_thread());
        return;
    }
    gSpiVa = reinterpret_cast<volatile uint8_t *>(gSpiMap->getVirtualAddress());

    // Touch reset pin: /soc/aon/gpio@170000 (phandle 0x0c in DT)
    // (aon ranges 0x64000000+0x170000=0x64170000), pin 14 = bank0 bit14.
    IOMemoryDescriptor *gpioDesc = IOMemoryDescriptor::withPhysicalAddress(
        0x64170000ULL, 0x10000ULL, kIODirectionInOut);
    IOMemoryMap *gpioMap = gpioDesc ? gpioDesc->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(gpioDesc);
    if (gpioMap && gpioMap->getVirtualAddress()) {
        volatile uint32_t *g0 = reinterpret_cast<volatile uint32_t *>(gpioMap->getVirtualAddress());
        printf("W201DS Touch: GPIO14 DATA=%08x DIR=%08x DMSK=%08x INEN=%08x\n",
               g0[0], g0[2], g0[1], g0[0x28U / 4U]);
        // Linux himax_gpio_power_config(): gpio_request -> DMSK=1;
        // gpio_direction_output(reset,0); usleep 2ms; gpio_direction_output(reset,1)
        // (drivers/gpio/gpio-sprd.c: DIR=1, INEN=0, DATA=value).
        g0[1] |= (1U << 14);             // DMSK
        g0[2] |= (1U << 14);             // DIR = output
        g0[0x28U / 4U] &= ~(1U << 14);   // INEN = 0
        g0[0] &= ~(1U << 14);            // DATA = 0 -> assert reset
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(2000);
        g0[0] |= (1U << 14);             // DATA = 1 -> release reset
        __asm__ volatile("dsb sy" ::: "memory");
        IODelay(20000);                  // let the HX83102J firmware come up
        printf("W201DS Touch: GPIO14 reset done DATA=%08x DIR=%08x DMSK=%08x INEN=%08x\n",
               g0[0], g0[2], g0[1], g0[0x28U / 4U]);
        gpioMap->release();
    } else {
        OSSafeReleaseNULL(gpioMap);
        printf("W201DS Touch: GPIO map failed\n");
    }

    himaxBurstEnable(0);
    uint32_t icId = himaxReadAhb32(0x900000D0U);
    w201ds_touch_stats[1] = icId;
    printf("W201DS Touch: SPI @ 0x%llx HX83102J probe id=0x%08x\n",
           (unsigned long long)kSpiPhysBase, icId);
    if (icId == 0 || icId == 0xFFFFFFFFU) {
        icId = himaxProbePreamble();
        w201ds_touch_stats[1] = icId;
        printf("W201DS Touch: probe id after preamble=0x%08x\n", icId);
    }
    if (icId == 0 || icId == 0xFFFFFFFFU) {
        // Controller likely needs AP-APB SPI clock enable or HX83102J zero-flash firmware upload
        w201ds_touch_stats[0] = 3;
        thread_terminate(current_thread());
        return;
    }

    w201ds_touch_stats[0] = 4;
    bool wasDown = false;
    uint16_t lastX = 0, lastY = 0;

    // 3. Poll Himax 128-byte coordinate packet (0x30) at ~60 Hz
    for (;;) {
        IOSleep(16);
        uint8_t pkt[128] = {0};
        if (!himaxBusRead(0x30U, pkt, sizeof(pkt))) {
            continue;
        }
        // Check Himax checksum (sum of first 128 bytes == 0 mod 256, non-zero header)
        uint8_t sum = 0;
        bool allZero = true, allFF = true;
        for (unsigned i = 0; i < 64; ++i) {
            sum = static_cast<uint8_t>(sum + pkt[i]);
            if (pkt[i] != 0) allZero = false;
            if (pkt[i] != 0xFFU) allFF = false;
        }
        if (allZero || allFF || sum != 0) {
            continue;
        }
        // Himax 4-byte finger-0 format: [x_hi, x_lo, y_hi, y_lo]; 0xFFFF = lifted
        uint16_t x = static_cast<uint16_t>((pkt[0] << 8) | pkt[1]);
        uint16_t y = static_cast<uint16_t>((pkt[2] << 8) | pkt[3]);
        bool down = (x != 0xFFFFU && y != 0xFFFFU && x <= kPanelMaxX && y <= kPanelMaxY);
        if (down) {
            lastX = x;
            lastY = y;
            wasDown = true;
            dispatchPointerReport(true, x, y);
        } else if (wasDown) {
            wasDown = false;
            dispatchPointerReport(false, lastX, lastY);
        }
    }
}

} // namespace

extern "C" void w201ds_touch_probe(void)
{
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("w201ds-touch", &enabled, sizeof(enabled)) || enabled == 0) {
        return;
    }
    thread_t th = nullptr;
    if (kernel_thread_start(touchWorker, nullptr, &th) == KERN_SUCCESS) {
        thread_deallocate(th);
    }
}
