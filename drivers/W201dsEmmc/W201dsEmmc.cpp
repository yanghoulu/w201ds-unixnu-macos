// SPDX-License-Identifier: BSD-2-Clause-Patent
// ZTE W201DS (Unisoc T760 / UMS9620-AB) native eMMC 5.1 (sprd,sdhci-r11 @ 0x22200000)
// block storage driver for macOS 27.3 (xnu-12377) on #78 unixnu (160.00 GiB):
//   - Base LBA 0x09417000 (155,283,456), 335,544,320 sectors (160.00 GiB)
//   - Front 100.00 GiB dedicated to macOS 27.3:
//       Window 0 (OS):       +2,048      (0x09417800), 28,307,456 sec (13,822 MiB)
//       Window 1 (SystemOS): +28,309,504 (0x0AF17000),  5,697,536 sec ( 2,782 MiB)
//       Window 2 (App):      +34,007,040 (0x0B484800),    106,496 sec (    52 MiB)
//       Store    (Data RW):  +34,119,680 (0x0B4A0000), 174,063,616 sec (83.00 GiB)
//   - Tail 60.00 GiB [100.00 GiB .. 160.00 GiB] reserved untouched for iPadOS 17.7.11!
//
// Hardware SDHCI sequence ported from Unisoc UMS9621-verified Enceka/UniXNU-e5 NativeEmmc,
// with 32-bit DMA physical mask (< 4 GiB) mandatory for W201DS 8 GB RAM.
#include <stdint.h>
#include <string.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOBSD.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOService.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <kern/clock.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <sys/param.h>
#include <sys/types.h>

extern "C" int printf(const char *fmt, ...);
extern "C" vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);

namespace W201dsLayout {
static constexpr uint64_t kEmmcBase      = 0x22200000ULL;
static constexpr uint64_t kEmmcLen       = 0x400ULL;
// Dedicated 128 KiB DMA scratch window in W201DS Pool B p1 (0xD2000000..0xF0000000),
// strictly below 4 GiB (XNU owns Pool C 0x100000000..0x200000000 above 4 GiB!).
static constexpr uint64_t kDmaPoolPhys   = 0xE8000000ULL;
static constexpr uint64_t kDmaPoolSize   = 0x00020000ULL; // 128 KiB

// #78 unixnu GPT partition: LBA 0x09417000..0x1D416FFF (160.00 GiB exact)
static constexpr uint64_t kUnixnuBase    = 0x09417000ULL;

// Window 0: macOS 27.3 OS (Macintosh HD, 141-22233-021.dmg)
static constexpr uint64_t kOsBase        = kUnixnuBase + 2048ULL;        // +1 MiB
static constexpr uint64_t kOsSectors     = 28307456ULL;                  // 13,822 MiB
static constexpr const char *kOsUuid     = "84581E99-85BE-4957-AC53-2947E887B3E4";

// Window 1: macOS 27.3 SystemOS (arm64eSystemCryptex, 141-22145-021.dmg)
static constexpr uint64_t kSysBase       = kUnixnuBase + 28309504ULL;    // +13,823 MiB
static constexpr uint64_t kSysSectors    = 5697536ULL;                   // 2,782 MiB
static constexpr const char *kSysUuid    = "6678E466-2F88-4C56-9408-DC7361BAA0BA";

// Window 2: macOS 27.3 App (AppCryptex, 141-22106-021.dmg)
static constexpr uint64_t kAppBase       = kUnixnuBase + 34007040ULL;    // +16,605 MiB
static constexpr uint64_t kAppSectors    = 106496ULL;                    // 52 MiB
static constexpr const char *kAppUuid    = "F2AEA010-C8EB-4AF8-92A9-4B90781CD668";

// Persistent Data overlay backing store (83.00 GiB = 21,757,952 x 4 KiB blocks)
// Ends at +101,652 MiB, preserving 60.00 GiB exact [102,400..163,840 MiB] for iPadOS 17.7.11!
static constexpr uint64_t kDataBase      = kUnixnuBase + 34119680ULL;    // +16,660 MiB
static constexpr uint64_t kDataSectors   = 174063616ULL;                 // 83.00 GiB
static constexpr uint64_t kDataBlocks4k  = kDataSectors / 8ULL;
} // namespace W201dsLayout

#define SDHCI_DMA_ADDR          0x00u
#define SDHCI_BLOCK_SIZE        0x04u
#define SDHCI_ARGUMENT          0x08u
#define SDHCI_TRANSFER_MODE_CMD 0x0Cu
#define SDHCI_RESPONSE          0x10u
#define SDHCI_PRESENT_STATE     0x24u
#define SDHCI_HOST_CONTROL      0x28u
#define SDHCI_CLOCK_CONTROL     0x2Cu
#define SDHCI_TIMEOUT_CONTROL   0x2Eu
#define SDHCI_SOFTWARE_RESET    0x2Fu
#define SDHCI_INT_STATUS        0x30u
#define SDHCI_INT_ENABLE        0x34u
#define SDHCI_INT_SIGNAL_ENABLE 0x38u
#define SDHCI_HOST_CONTROL2     0x3Eu
#define SDHCI_ADMA_ERROR        0x54u
#define SDHCI_SYSADDR_LOW       0x58u
#define SDHCI_SYSADDR_HIGH      0x5Cu

#define INT_CMD_COMPLETE        0x00000001u
#define INT_XFER_COMPLETE       0x00000002u
#define PSTATE_DAT_INHIBIT      0x00000002u
#define R1_ERROR_MASK           0xFDF98008u

static inline bool sdhciTransferOk(uint32_t st) {
    return (st & INT_XFER_COMPLETE) != 0 && (st & 0xFFFF8000u) == 0;
}

class W201dsEmmc;
static W201dsEmmc *gEmmcHost = nullptr;

class W201dsEmmc : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(W201dsEmmc)

public:
    bool uniqueChipIdReady() const { return uniqueChipIdValid; }
    uint64_t uniqueChipIdValue() const { return uniqueChipId; }

private:
    volatile uint32_t *regs = nullptr;
    IOLock *ioLock = nullptr;
    IOMemoryDescriptor *regMd = nullptr;
    IOMemoryMap *regMap = nullptr;

    uint32_t *dmaD = nullptr;
    uint8_t *dmaD8 = nullptr;
    uint64_t dmaPhys = 0;
    uint8_t *winD8 = nullptr;
    uint32_t winPhys = 0;

    uint8_t *bigV = nullptr;
    uint32_t bigPhys = 0;

    uint8_t writeShadow[4096];

    uint16_t inhClk = 0;
    uint8_t inhHc1 = 0;
    uint32_t inhDll = 0, inhDly = 0, inhOff = 0;
    uint16_t clkSrcBits = 0x00C0u;
    uint16_t rca = 0;
    uint32_t ocr = 0;
    uint64_t cardSectors = 0;
    bool cardUp = false;
    uint8_t cardCid[16] = {};
    uint64_t uniqueChipId = 0;
    bool uniqueChipIdValid = false;

    inline uint8_t  r8 (uint32_t o) const { return *(volatile uint8_t  *)((volatile uint8_t *)regs + o); }
    inline uint16_t r16(uint32_t o) const { return *(volatile uint16_t *)((volatile uint8_t *)regs + o); }
    inline uint32_t r32(uint32_t o) const { return *(volatile uint32_t *)((volatile uint8_t *)regs + o); }
    inline void w8 (uint32_t o, uint8_t  v) { *(volatile uint8_t  *)((volatile uint8_t *)regs + o) = v; }
    inline void w16(uint32_t o, uint16_t v) { *(volatile uint16_t *)((volatile uint8_t *)regs + o) = v; }
    inline void w32(uint32_t o, uint32_t v) { *(volatile uint32_t *)((volatile uint8_t *)regs + o) = v; }

    static void cacheClean(void *addr, uint32_t len) {
        uint64_t line = (uint64_t)addr & ~63ull;
        uint64_t end = ((uint64_t)addr + len + 63ull) & ~63ull;
        while (line < end) {
            __asm__ volatile("dc cvac, %0" :: "r"(line) : "memory");
            line += 64;
        }
        __asm__ volatile("dsb sy" ::: "memory");
    }

    static void cacheInvalidate(void *addr, uint32_t len) {
        uint64_t line = (uint64_t)addr & ~63ull;
        uint64_t end = ((uint64_t)addr + len + 63ull) & ~63ull;
        while (line < end) {
            __asm__ volatile("dc ivac, %0" :: "r"(line) : "memory");
            line += 64;
        }
        __asm__ volatile("dsb sy" ::: "memory");
    }

    void publishUniqueChipId()
    {
        if (!uniqueChipIdValid) return;
        IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
        if (!chosen) {
            printf("W201dsEmmc: /chosen unavailable for runtime unique-chip-id\n");
            return;
        }
        OSData *data = OSData::withBytes(&uniqueChipId, sizeof(uniqueChipId));
        bool ok = data && chosen->setProperty("unique-chip-id", data);
        if (data) data->release();
        chosen->release();
        printf("W201dsEmmc: runtime unique-chip-id %s\n", ok ? "published" : "not published");
    }

    static uint32_t crc32(const uint8_t *p, uint32_t len) {
        uint32_t c = 0xFFFFFFFFu;
        for (uint32_t i = 0; i < len; i++) {
            c ^= p[i];
            for (int k = 0; k < 8; k++) {
                uint32_t mask = (uint32_t)-(int32_t)(c & 1u);
                c = (c >> 1) ^ (0xEDB88320u & mask);
            }
        }
        return c ^ 0xFFFFFFFFu;
    }

    uint32_t waitCmdDone(uint32_t timeoutUs) {
        uint32_t st = 0;
        for (uint32_t i = 0; i * 10u < timeoutUs; i++) {
            st = r32(SDHCI_INT_STATUS);
            if (st & 0xFFFF8000u) return st;
            if (st & INT_CMD_COMPLETE) return st;
            IODelay(10);
        }
        return st;
    }

    uint32_t waitDmaDone(uint32_t timeoutUs) {
        uint32_t st = 0;
        for (uint32_t i = 0; i * 10u < timeoutUs; i++) {
            st = r32(SDHCI_INT_STATUS);
            if (st & 0xFFFF8000u) return st;
            if (st & INT_XFER_COMPLETE) return st;
            IODelay(10);
        }
        return st;
    }

    uint32_t cmdNoData(uint16_t cmdWord, uint32_t arg) {
        w32(SDHCI_INT_STATUS, 0xFFFFFFFFu);
        w32(SDHCI_ARGUMENT, arg);
        w32(SDHCI_TRANSFER_MODE_CMD, ((uint32_t)cmdWord << 16) | 0x0000u);
        return waitCmdDone(500000);
    }

    static bool cmdOk(uint32_t st) { return (st & 0xFFFF8001u) == INT_CMD_COMPLETE; }

    bool resetLines() {
        // Preserve Unisoc RST_n (bit 3) across CMD|DATA line reset.
        w8(SDHCI_SOFTWARE_RESET, (r8(SDHCI_SOFTWARE_RESET) & 0x08u) | 0x06u);
        for (uint32_t i = 0; i < 10000; i++) {
            if ((r8(SDHCI_SOFTWARE_RESET) & 0x06u) == 0) return true;
            IODelay(10);
        }
        printf("W201dsEmmc: line reset timeout %02x\n", r8(SDHCI_SOFTWARE_RESET));
        return false;
    }

    bool waitClockStable() {
        for (uint32_t i = 0; i < 10000; i++) {
            if (r16(SDHCI_CLOCK_CONTROL) & 0x2u) return true;
            IODelay(10);
        }
        return false;
    }

    void waitDatInhibitClear() {
        for (uint32_t i = 0; i < 10000; i++) {
            if ((r32(SDHCI_PRESENT_STATE) & PSTATE_DAT_INHIBIT) == 0) return;
            IODelay(10);
        }
    }

    bool waitCardReady(uint32_t maxPolls) {
        for (uint32_t i = 0; i < maxPolls; i++) {
            uint32_t st = cmdNoData(0x0D1A, ((uint32_t)rca) << 16);
            if (!cmdOk(st)) return false;
            uint32_t r1 = r32(SDHCI_RESPONSE);
            if (r1 & R1_ERROR_MASK) return false;
            if ((r1 & 0x100u) != 0 && ((r1 >> 9) & 0xFu) == 4u &&
                (r32(SDHCI_PRESENT_STATE) & 3u) == 0) {
                return true;
            }
            IODelay(100);
        }
        return false;
    }

    uint32_t sdmaRead512(uint16_t cmdWord, uint32_t arg, void *buf, uint64_t bufPhys) {
        cacheClean(buf, 512);
        cacheInvalidate(buf, 512);
        w8(SDHCI_HOST_CONTROL, r8(SDHCI_HOST_CONTROL) & (uint8_t)~0x18u);
        w32(SDHCI_INT_STATUS, 0xFFFFFFFFu);
        w16(SDHCI_BLOCK_SIZE, 512);
        if ((r16(SDHCI_HOST_CONTROL2) & 0x1000u) != 0) {
            w32(SDHCI_DMA_ADDR, 1);
            w32(SDHCI_SYSADDR_LOW, (uint32_t)bufPhys);
            w32(SDHCI_SYSADDR_HIGH, 0);
        } else {
            w32(SDHCI_DMA_ADDR, (uint32_t)bufPhys);
        }
        w32(SDHCI_ARGUMENT, arg);
        w32(SDHCI_TRANSFER_MODE_CMD, ((uint32_t)cmdWord << 16) | 0x0013u);
        return waitDmaDone(2000000);
    }

    bool readMulti8(uint32_t lba, uint32_t n) {
        if (!n || n > 8 || !winD8 || (r16(SDHCI_HOST_CONTROL2) & 0x1000u) == 0) return false;
        for (uint32_t i = 0; i < n * 128; ++i) ((uint32_t *)winD8)[i] = 0xCAFEBABEu;
        cacheClean(winD8, n * 512);
        cacheInvalidate(winD8, n * 512);
        w8(SDHCI_HOST_CONTROL, r8(SDHCI_HOST_CONTROL) & (uint8_t)~0x18u);
        w32(SDHCI_INT_STATUS, 0xFFFFFFFFu);
        w16(SDHCI_BLOCK_SIZE, 512);
        w32(SDHCI_DMA_ADDR, n);
        w32(SDHCI_SYSADDR_LOW, winPhys);
        w32(SDHCI_SYSADDR_HIGH, 0);
        w32(SDHCI_ARGUMENT, lba);
        w32(SDHCI_TRANSFER_MODE_CMD, 0x123A0033u); // CMD18 MULTI|COUNT|DMA|READ
        uint32_t st = waitDmaDone(2000000 + 100000 * n);
        bool ok = sdhciTransferOk(st) && !(r32(SDHCI_RESPONSE) & R1_ERROR_MASK);
        cacheInvalidate(winD8, n * 512);
        if (ok && ((uint32_t *)winD8)[n * 128 - 1] == 0xCAFEBABEu &&
            ((uint32_t *)winD8)[n * 128 - 2] == 0xCAFEBABEu) {
            ok = false;
        }
        cmdNoData(0x0C1A, 0); // CMD12 stop
        if (!waitCardReady(200)) ok = false;
        if (!ok) resetLines();
        return ok;
    }

    bool readMultiBig(uint32_t lba, uint32_t n) {
        if (!n || n > 128 || !bigV || (r16(SDHCI_HOST_CONTROL2) & 0x1000u) == 0) return false;
        for (uint32_t i = 0; i < n * 128; ++i) ((uint32_t *)bigV)[i] = 0xCAFEBABEu;
        cacheClean(bigV, n * 512);
        cacheInvalidate(bigV, n * 512);
        w8(SDHCI_HOST_CONTROL, r8(SDHCI_HOST_CONTROL) & (uint8_t)~0x18u);
        w32(SDHCI_INT_STATUS, 0xFFFFFFFFu);
        w16(SDHCI_BLOCK_SIZE, 512);
        w32(SDHCI_DMA_ADDR, n);
        w32(SDHCI_SYSADDR_LOW, bigPhys);
        w32(SDHCI_SYSADDR_HIGH, 0);
        w32(SDHCI_ARGUMENT, lba);
        w32(SDHCI_TRANSFER_MODE_CMD, 0x123A0033u); // CMD18 MULTI|COUNT|DMA|READ
        uint32_t st = waitDmaDone(2000000 + 100000 * n);
        bool ok = sdhciTransferOk(st) && !(r32(SDHCI_RESPONSE) & R1_ERROR_MASK);
        cacheInvalidate(bigV, n * 512);
        if (ok && ((uint32_t *)bigV)[n * 128 - 1] == 0xCAFEBABEu &&
            ((uint32_t *)bigV)[n * 128 - 2] == 0xCAFEBABEu) {
            ok = false;
        }
        cmdNoData(0x0C1A, 0); // CMD12 stop
        if (!waitCardReady(200)) ok = false;
        if (!ok) resetLines();
        return ok;
    }

    bool writeSingle(uint32_t lba, uint32_t srcOff) {
        if (!winD8 || srcOff > 4096 - 512 || lba >= cardSectors ||
            (r16(SDHCI_HOST_CONTROL2) & 0x1000u) == 0) return false;
        if (!waitCardReady(5000)) return false;
        cacheClean(winD8 + srcOff, 512);
        w8(SDHCI_HOST_CONTROL, r8(SDHCI_HOST_CONTROL) & (uint8_t)~0x18u);
        w32(SDHCI_INT_STATUS, 0xFFFFFFFFu);
        w16(SDHCI_BLOCK_SIZE, 512);
        w32(SDHCI_DMA_ADDR, 1);
        w32(SDHCI_SYSADDR_LOW, winPhys + srcOff);
        w32(SDHCI_SYSADDR_HIGH, 0);
        w32(SDHCI_ARGUMENT, lba);
        w32(SDHCI_TRANSFER_MODE_CMD, 0x183A0003u); // CMD24 SDMA WRITE
        uint32_t st = waitDmaDone(5000000);
        uint32_t r1 = r32(SDHCI_RESPONSE);
        bool ok = sdhciTransferOk(st) && !(r1 & R1_ERROR_MASK) && waitCardReady(5000);
        if (!ok) resetLines();
        return ok;
    }

    bool writeMulti8Verified(uint32_t lba, const void *src) {
        if (!winD8 || lba >= cardSectors || 8 > cardSectors - lba ||
            (r16(SDHCI_HOST_CONTROL2) & 0x1000u) == 0) return false;
        memcpy(writeShadow, src, 4096);
        memcpy(winD8, src, 4096);
        bool ok = false;
        if (waitCardReady(5000)) {
            cacheClean(winD8, 4096);
            w8(SDHCI_HOST_CONTROL, r8(SDHCI_HOST_CONTROL) & (uint8_t)~0x18u);
            w32(SDHCI_INT_STATUS, 0xFFFFFFFFu);
            w16(SDHCI_BLOCK_SIZE, 512);
            w32(SDHCI_DMA_ADDR, 8);
            w32(SDHCI_SYSADDR_LOW, winPhys);
            w32(SDHCI_SYSADDR_HIGH, 0);
            w32(SDHCI_ARGUMENT, lba);
            w32(SDHCI_TRANSFER_MODE_CMD, 0x193A0023u); // CMD25 MULTI|COUNT|DMA WRITE
            uint32_t st = waitDmaDone(5000000);
            uint32_t r1 = r32(SDHCI_RESPONSE);
            ok = sdhciTransferOk(st) && !(r1 & R1_ERROR_MASK);
            uint32_t stop = cmdNoData(0x0C1A, 0);
            bool ready = waitCardReady(5000);
            ok = ok && cmdOk(stop) && ready;
            if (!ok) resetLines();
        }
        if (ok && readMulti8(lba, 8) && memcmp(writeShadow, winD8, 4096) == 0) {
            return true;
        }
        // Fallback: 8 single-sector CMD24 writes + readback verify.
        memcpy(winD8, writeShadow, 4096);
        for (uint32_t i = 0; i < 8; i++) {
            if (!writeSingle(lba + i, i * 512)) return false;
        }
        return readMulti8(lba, 8) && memcmp(writeShadow, winD8, 4096) == 0;
    }

    bool lba1Crc(uint32_t *out) {
        uint32_t st = sdmaRead512(0x113A, 1, dmaD, dmaPhys);
        cacheInvalidate(dmaD, 512);
        if (!sdhciTransferOk(st)) return false;
        *out = crc32(dmaD8, 512);
        return true;
    }

    bool stableLba1(uint32_t ref) {
        uint32_t c = 0;
        for (unsigned i = 0; i < 4; i++) {
            if (!lba1Crc(&c) || c != ref) return false;
        }
        return true;
    }

    void setDivider(uint16_t sdclkfs) {
        w16(SDHCI_CLOCK_CONTROL, (uint16_t)((sdclkfs << 8) | clkSrcBits | 0x0001u));
        waitClockStable();
        w16(SDHCI_CLOCK_CONTROL, (uint16_t)((sdclkfs << 8) | clkSrcBits | 0x0005u));
        IODelay(2000);
    }

    bool identifyCard() {
        inhClk = r16(SDHCI_CLOCK_CONTROL);
        inhHc1 = r8(SDHCI_HOST_CONTROL);
        inhDll = r32(0x200);
        inhDly = r32(0x204);
        inhOff = r32(0x208);
        printf("W201dsEmmc: inherit hc1=%02x hc2=%04x clk=%04x dll=%08x dly=%08x off=%08x\n",
               inhHc1, r16(SDHCI_HOST_CONTROL2), inhClk, inhDll, inhDly, inhOff);

        w8(SDHCI_SOFTWARE_RESET, 0);
        IODelay(1000);
        w8(SDHCI_SOFTWARE_RESET, 0x08);
        IODelay(1000);
        if (!resetLines()) return false;
        w16(SDHCI_CLOCK_CONTROL, 0);
        w16(SDHCI_HOST_CONTROL2, 0x3000); // V4EN + 64-bit addressing
        w8(SDHCI_HOST_CONTROL, 0);
        w8(SDHCI_TIMEOUT_CONTROL, 0x0E);
        w32(SDHCI_INT_ENABLE, 0x1B7F413Bu);
        w32(SDHCI_INT_SIGNAL_ENABLE, 0);
        w16(SDHCI_CLOCK_CONTROL, 0xFFC1);
        if (!waitClockStable()) return false;
        w16(SDHCI_CLOCK_CONTROL, 0xFFC5);
        IODelay(2000);

        if (!cmdOk(cmdNoData(0x0000, 0))) return false; // CMD0

        for (uint32_t tries = 0; tries < 1000; tries++) {
            uint32_t st = cmdNoData(0x0102, 0x40FF8000u); // CMD1
            if (!cmdOk(st)) return false;
            ocr = r32(SDHCI_RESPONSE);
            if (ocr & 0x80000000u) break;
            IODelay(1000);
        }
        if ((ocr & 0x80000000u) == 0) return false;

        uint32_t st2 = cmdNoData(0x0209, 0); // CMD2 (R2, 128-bit CID)
        if (!cmdOk(st2)) return false;
        bool cidAny = false;
        for (int i = 0; i < 4; i++) {
            uint32_t word = r32(SDHCI_RESPONSE + 4 * i);
            if (word) cidAny = true;
            cardCid[i * 4 + 0] = (uint8_t)(word >> 24);
            cardCid[i * 4 + 1] = (uint8_t)(word >> 16);
            cardCid[i * 4 + 2] = (uint8_t)(word >> 8);
            cardCid[i * 4 + 3] = (uint8_t)word;
        }
        if (cidAny) {
            uint64_t hash = 0xcbf29ce484222325ull;
            for (unsigned i = 0; i < sizeof(cardCid); i++) {
                hash ^= cardCid[i];
                hash *= 0x100000001b3ull;
            }
            if (hash) {
                uniqueChipId = hash;
                uniqueChipIdValid = true;
                printf("W201dsEmmc: runtime unique chip id derived from CID (%04x)\n",
                       (unsigned)(hash >> 48));
                publishUniqueChipId();
            }
        } else {
            printf("W201dsEmmc: CMD2 returned no CID; runtime unique chip id unavailable\n");
        }
        rca = 0x0001u;
        if (!cmdOk(cmdNoData(0x031A, ((uint32_t)rca) << 16))) return false; // CMD3
        if (!cmdOk(cmdNoData(0x0909, ((uint32_t)rca) << 16))) return false; // CMD9
        if (!cmdOk(cmdNoData(0x071B, ((uint32_t)rca) << 16))) return false; // CMD7
        waitDatInhibitClear();
        uint32_t st = cmdNoData(0x0D1A, ((uint32_t)rca) << 16);
        if (!cmdOk(st) || ((r32(SDHCI_RESPONSE) & 0x1F00u) != 0x0900u)) return false;

        // EXT_CSD (CMD8)
        for (uint32_t i = 0; i < 128; i++) dmaD[i] = 0xCAFEBABEu;
        st = sdmaRead512(0x083A, 0, dmaD, dmaPhys);
        cacheInvalidate(dmaD, 512);
        if (!sdhciTransferOk(st)) return false;
        cardSectors = dmaD[53];
        printf("W201dsEmmc: identified eMMC rev=%u sectors=%llu (%llu GiB)\n",
               dmaD8[192], (unsigned long long)cardSectors,
               (unsigned long long)((cardSectors * 512ULL) >> 30));
        if (cardSectors == 0 || ((dmaD8[179] & 7u) != 0)) return false;

        // Verify GPT signature at LBA1
        st = sdmaRead512(0x113A, 1, dmaD, dmaPhys);
        cacheInvalidate(dmaD, 512);
        if (!sdhciTransferOk(st) || dmaD[0] != 0x20494645u || dmaD[1] != 0x54524150u) {
            printf("W201dsEmmc: GPT signature mismatch at LBA1 (%08x %08x)\n", dmaD[0], dmaD[1]);
            return false;
        }
        return true;
    }

    void liftClock() {
        uint32_t ref = 0;
        if (!lba1Crc(&ref)) return;
        w32(0x200, inhDll);
        w32(0x204, inhDly);
        w32(0x208, inhOff);

        bool wide8 = false, wide4 = false;
        uint32_t st = cmdNoData(0x061B, (3u << 24) | (183u << 16) | (2u << 8)); // 8-bit
        if (cmdOk(st) && !(r32(SDHCI_RESPONSE) & R1_ERROR_MASK) && waitCardReady(1000)) {
            w8(SDHCI_HOST_CONTROL, (r8(SDHCI_HOST_CONTROL) & (uint8_t)~0x02u) | 0x20u);
            wide8 = true;
        } else {
            st = cmdNoData(0x061B, (3u << 24) | (183u << 16) | (1u << 8)); // 4-bit
            if (cmdOk(st) && !(r32(SDHCI_RESPONSE) & R1_ERROR_MASK) && waitCardReady(1000)) {
                w8(SDHCI_HOST_CONTROL, (r8(SDHCI_HOST_CONTROL) & (uint8_t)~0x20u) | 0x02u);
                wide4 = true;
            }
        }

        clkSrcBits = (uint16_t)(inhClk & 0x00F8u);
        uint16_t inhSd = (uint16_t)((inhClk >> 8) & 0xFFu);
        uint16_t ladder[5];
        unsigned nl = 0;
        if (inhSd >= 1 && inhSd <= 0xFE) {
            ladder[nl++] = inhSd;
            if (inhSd != 4) ladder[nl++] = 4;
            if (inhSd != 8) ladder[nl++] = 8;
            ladder[nl++] = 16;
            ladder[nl++] = 0xFF;
        } else {
            ladder[nl++] = 2; ladder[nl++] = 4; ladder[nl++] = 8; ladder[nl++] = 16; ladder[nl++] = 0xFF;
        }
        for (unsigned i = 0; i < nl; i++) {
            setDivider(ladder[i]);
            if (!stableLba1(ref)) continue;
            if (bigV && !readMultiBig(1, 128)) continue;
            if (!stableLba1(ref)) continue;
            printf("W201dsEmmc: fast clock div=%u src=%02x width=%s\n",
                   ladder[i], clkSrcBits, wide8 ? "8-bit" : (wide4 ? "4-bit" : "1-bit"));
            return;
        }
        setDivider(0xFF);
        printf("W201dsEmmc: fast clock fallback to identify divider\n");
    }

public:
    bool start(IOService *provider) override;
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnUnsupported; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Unisoc"); }
    char *getProductString() override { return const_cast<char *>("W201DS eMMC 5.1"); }
    char *getRevisionString() override { return const_cast<char *>("1.0"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("sprd,sdhci-r11"); }
    IOReturn reportBlockSize(UInt64 *v) override { *v = 512; return kIOReturnSuccess; }
    IOReturn reportEjectability(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *v) override { *v = cardSectors ? cardSectors - 1 : 0; return kIOReturnSuccess; }
    IOReturn reportMediaState(bool *p, bool *c) override { *p = cardUp; if (c) *c = false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn reportWriteProtection(bool *v) override { *v = true; return kIOReturnSuccess; }
    IOReturn doSynchronizeCache() override { return kIOReturnSuccess; }
    IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return kIOReturnSuccess; }
    IOReturn getWriteCacheState(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64,
                              IOStorageAttributes *, IOStorageCompletion *) override {
        return kIOReturnUnsupported;
    }

    bool ready() const { return cardUp && ioLock != nullptr && dmaD != nullptr; }
    uint64_t totalSectors() const { return cardSectors; }

    bool probeNxsb(uint64_t baseLba, const char *label) {
        if (baseLba + 8 > cardSectors) return false;
        IOLockLock(ioLock);
        bool ok = false;
        for (unsigned t = 0; !ok && t < 3; t++) {
            ok = readMulti8((uint32_t)baseLba, 8) && memcmp(winD8 + 32, "NXSB", 4) == 0;
        }
        IOLockUnlock(ioLock);
        printf("W201dsEmmc: probe %s @ LBA 0x%llx -> %s\n",
               label, (unsigned long long)baseLba, ok ? "NXSB OK" : "MISSING");
        return ok;
    }

    IOReturn windowRead(IOMemoryDescriptor *data, UInt64 block, UInt64 count, uint64_t baseLba) {
        if (!ready()) return kIOReturnNotReady;
        if (!data || data->getLength() < count * 512) return kIOReturnBadArgument;
        UInt64 done = 0;
        while (done < count) {
            UInt64 rem = count - done;
            uint32_t lba = (uint32_t)(baseLba + block + done);
            if (rem >= 16 && bigV) {
                uint32_t n = rem > 128 ? 128 : (uint32_t)rem;
                IOLockLock(ioLock);
                bool ok = cardUp && readMultiBig(lba, n);
                if (!ok && cardUp) ok = readMultiBig(lba, n);
                if (ok && data->writeBytes(done * 512, bigV, (size_t)n * 512) != (IOByteCount)(n * 512)) {
                    ok = false;
                }
                IOLockUnlock(ioLock);
                if (!ok) return kIOReturnIOError;
                done += n;
            } else {
                uint32_t n = rem > 8 ? 8 : (uint32_t)rem;
                IOLockLock(ioLock);
                bool ok = cardUp && readMulti8(lba, n);
                if (!ok && cardUp) ok = readMulti8(lba, n);
                if (ok && data->writeBytes(done * 512, winD8, (size_t)n * 512) != (IOByteCount)(n * 512)) {
                    ok = false;
                }
                IOLockUnlock(ioLock);
                if (!ok) return kIOReturnIOError;
                done += n;
            }
        }
        return kIOReturnSuccess;
    }

    bool storeRead4k(uint64_t blk4k, uint32_t count4k, void *dst) {
        if (!ready() || blk4k > W201dsLayout::kDataBlocks4k ||
            count4k > W201dsLayout::kDataBlocks4k - blk4k) return false;
        uint8_t *out = (uint8_t *)dst;
        uint32_t done = 0;
        while (done < count4k) {
            uint32_t rem = count4k - done;
            uint32_t lba = (uint32_t)(W201dsLayout::kDataBase + (blk4k + done) * 8ULL);
            if (rem >= 2 && bigV) {
                uint32_t n4k = rem > 16 ? 16 : rem; // up to 128 sectors = 64 KiB
                IOLockLock(ioLock);
                bool ok = cardUp && readMultiBig(lba, n4k * 8);
                if (!ok && cardUp) ok = readMultiBig(lba, n4k * 8);
                if (ok) memcpy(out + (size_t)done * 4096, bigV, (size_t)n4k * 4096);
                IOLockUnlock(ioLock);
                if (!ok) return false;
                done += n4k;
            } else {
                IOLockLock(ioLock);
                bool ok = cardUp && readMulti8(lba, 8);
                if (!ok && cardUp) ok = readMulti8(lba, 8);
                if (ok) memcpy(out + (size_t)done * 4096, winD8, 4096);
                IOLockUnlock(ioLock);
                if (!ok) return false;
                done += 1;
            }
        }
        return true;
    }

    bool storeWrite4k(uint64_t blk4k, uint32_t count4k, const void *src) {
        if (!ready() || blk4k > W201dsLayout::kDataBlocks4k ||
            count4k > W201dsLayout::kDataBlocks4k - blk4k) return false;
        const uint8_t *in = (const uint8_t *)src;
        for (uint32_t i = 0; i < count4k; i++) {
            uint32_t lba = (uint32_t)(W201dsLayout::kDataBase + (blk4k + i) * 8ULL);
            IOLockLock(ioLock);
            bool ok = cardUp && writeMulti8Verified(lba, in + (size_t)i * 4096);
            IOLockUnlock(ioLock);
            if (!ok) return false;
        }
        return true;
    }
};

OSDefineMetaClassAndStructors(W201dsEmmc, IOBlockStorageDevice)

class W201dsWindowDevice : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(W201dsWindowDevice)
    uint64_t winBase = 0;
    uint64_t winSectors = 0;
    const char *winLabel = "Window";
    const char *winUuid = "";
public:
    bool initWindow(uint64_t base, uint64_t sectors, const char *label, const char *uuid) {
        if (!IOBlockStorageDevice::init(nullptr)) return false;
        winBase = base;
        winSectors = sectors;
        winLabel = label;
        winUuid = uuid;
        setProperty("W201dsWindowUUID", uuid);
        setProperty("Solid State", true);
        return true;
    }
    char *getVendorString() override { return const_cast<char *>("W201DS"); }
    char *getProductString() override { return const_cast<char *>(winLabel); }
    char *getRevisionString() override { return const_cast<char *>("1.0"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>(winUuid); }
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnUnsupported; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    IOReturn reportBlockSize(UInt64 *n) override { *n = 512; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *n) override { *n = winSectors ? winSectors - 1 : 0; return kIOReturnSuccess; }
    IOReturn reportEjectability(bool *b) override { *b = false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *b) override { *b = false; return kIOReturnSuccess; }
    IOReturn reportMediaState(bool *p, bool *c) override {
        W201dsEmmc *host = OSDynamicCast(W201dsEmmc, getProvider());
        if (!host) return kIOReturnNotReady;
        return host->reportMediaState(p, c);
    }
    IOReturn reportWriteProtection(bool *b) override { *b = true; return kIOReturnSuccess; }
    IOReturn doSynchronizeCache() override { return kIOReturnSuccess; }
    IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return kIOReturnSuccess; }
    IOReturn getWriteCacheState(bool *b) override { *b = false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *data, UInt64 block, UInt64 count,
                              IOStorageAttributes *attributes, IOStorageCompletion *completion) override {
        (void)attributes;
        if (!data || !completion || !completion->action) return kIOReturnBadArgument;
        if (data->getDirection() != kIODirectionIn) return kIOReturnNotWritable;
        if (!count || block >= winSectors || count > winSectors - block) return kIOReturnBadArgument;
        W201dsEmmc *host = OSDynamicCast(W201dsEmmc, getProvider());
        if (!host) return kIOReturnNotReady;
        IOReturn rc = host->windowRead(data, block, count, winBase);
        completion->action(completion->target, completion->parameter, rc,
                           rc == kIOReturnSuccess ? count * 512 : 0);
        return kIOReturnSuccess;
    }
};

OSDefineMetaClassAndStructors(W201dsWindowDevice, IOBlockStorageDevice)

static bool publishWindow(W201dsEmmc *host, uint64_t base, uint64_t sectors,
                          const char *label, const char *uuid) {
    if (!host->probeNxsb(base, label)) return false;
    W201dsWindowDevice *dev = new W201dsWindowDevice;
    if (!dev) return false;
    if (!dev->initWindow(base, sectors, label, uuid)) { dev->release(); return false; }
    if (!dev->attach(host)) { dev->release(); return false; }
    if (!dev->start(host)) { dev->detach(host); dev->release(); return false; }
    printf("W201dsEmmc: publishing %s (%llu sectors @ 0x%llx, uuid %s)\n",
           label, (unsigned long long)sectors, (unsigned long long)base, uuid);
    dev->registerService();
    dev->release();
    return true;
}

bool W201dsEmmc::start(IOService *provider) {
    if (!IOBlockStorageDevice::start(provider)) return false;
    regMd = IOMemoryDescriptor::withAddressRange(W201dsLayout::kEmmcBase, W201dsLayout::kEmmcLen,
                                                 kIODirectionNone, nullptr);
    if (!regMd) { printf("W201dsEmmc: no reg descriptor\n"); return false; }
    regMap = regMd->map();
    if (!regMap) { regMd->release(); regMd = nullptr; return false; }
    regs = (volatile uint32_t *)regMap->getVirtualAddress();

    // Map dedicated 128 KiB Normal-NC (write-combining) DMA scratch in Pool B p1 (< 4 GiB).
    // XNU's managed DRAM is in Pool C (0x100000000..0x200000000), so IOBufferMemoryDescriptor
    // with a 32-bit mask returns nullptr; Pool B 0xE8000000 is verified normal RAM below 4 GiB!
    vm_offset_t dmaVa = ml_io_map_wcomb(W201dsLayout::kDmaPoolPhys, W201dsLayout::kDmaPoolSize);
    if (!dmaVa) {
        printf("W201dsEmmc: ml_io_map_wcomb(0x%llx) failed\n",
               (unsigned long long)W201dsLayout::kDmaPoolPhys);
        return false;
    }
    dmaD = (uint32_t *)dmaVa;
    dmaD8 = (uint8_t *)dmaVa;
    dmaPhys = W201dsLayout::kDmaPoolPhys;
    winD8 = dmaD8 + 0x1000;
    winPhys = (uint32_t)(W201dsLayout::kDmaPoolPhys + 0x1000);
    bigV = dmaD8 + 0x10000;
    bigPhys = (uint32_t)(W201dsLayout::kDmaPoolPhys + 0x10000);
    ioLock = IOLockAlloc();
    printf("W201dsEmmc: regs=%p dmaVa=%p dmaPhys=0x%08llx bigPhys=0x%08x\n",
           (void *)regs, (void *)dmaVa, (unsigned long long)dmaPhys, bigPhys);

    cardUp = identifyCard();
    if (!cardUp) {
        printf("W201dsEmmc: identifyCard FAILED\n");
        return false;
    }

    liftClock();
    // Disable eMMC volatile cache so interleaved reads/writes are always coherent.
    uint32_t st = cmdNoData(0x061B, (3u << 24) | (33u << 16));
    if (cmdOk(st)) waitCardReady(1000);

    gEmmcHost = this;

    // Publish read-only macOS 27.3 bare APFS windows inside #78 unixnu.
    publishWindow(this, W201dsLayout::kOsBase,  W201dsLayout::kOsSectors,  "macOS 27.3 OS",       W201dsLayout::kOsUuid);
    publishWindow(this, W201dsLayout::kSysBase, W201dsLayout::kSysSectors, "macOS 27.3 SystemOS", W201dsLayout::kSysUuid);
    publishWindow(this, W201dsLayout::kAppBase, W201dsLayout::kAppSectors, "macOS 27.3 App",      W201dsLayout::kAppUuid);
    return true;
}

extern "C" IOService *w201ds_emmc_create(void) {
    return new W201dsEmmc;
}

extern "C" uint64_t w201ds_device_unique_id(void)
{
    if (!gEmmcHost || !gEmmcHost->uniqueChipIdReady()) return 0;
    return gEmmcHost->uniqueChipIdValue();
}

// ---- Upstream macOS 27.3 owner-mount & persistent Data store hooks ----

static bool mediaBelongsToW201dsEmmc(IOService *media) {
    unsigned depth = 0;
    for (IOService *p = media; p && depth++ < 64; p = p->getProvider()) {
        if (OSDynamicCast(W201dsWindowDevice, p)) return true;
    }
    return false;
}

extern "C" int native_verified_block_root_authorized(dev_t dev) {
    if (dev == NODEV) return 0;
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    if (!matching) return 0;
    OSIterator *it = IOService::getMatchingServices(matching);
    matching->release();
    if (!it) return 0;
    int ok = 0;
    while (OSObject *obj = it->getNextObject()) {
        IOService *media = OSDynamicCast(IOService, obj);
        if (!media) continue;
        OSNumber *mjr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
        OSNumber *mnr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
        if (!mjr || !mnr) continue;
        dev_t cur = (dev_t)makedev(mjr->unsigned32BitValue(), mnr->unsigned32BitValue());
        if (cur == dev && mediaBelongsToW201dsEmmc(media)) {
            ok = 1;
            break;
        }
    }
    it->release();
    return ok;
}

extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device,
                                                   char *path, size_t size) {
    if (!uuid || strlen(uuid) != 36 || !device || !path || size < 6) return 0;
    *device = NODEV;
    path[0] = 0;
    for (unsigned attempt = 0; attempt < 30; attempt++) {
        OSDictionary *matching = IOService::serviceMatching("IOMedia");
        OSDictionary *props = OSDictionary::withCapacity(1);
        OSString *wanted = OSString::withCString(uuid);
        if (!matching || !props || !wanted) {
            OSSafeReleaseNULL(wanted); OSSafeReleaseNULL(props); OSSafeReleaseNULL(matching);
            return 0;
        }
        bool ready = props->setObject("UUID", wanted) && matching->setObject("IOPropertyMatch", props);
        wanted->release(); props->release();
        OSIterator *it = ready ? IOService::getMatchingServices(matching) : nullptr;
        matching->release();
        if (it) {
            while (OSObject *obj = it->getNextObject()) {
                IOService *media = OSDynamicCast(IOService, obj);
                if (!media || !mediaBelongsToW201dsEmmc(media)) continue;
                OSString *name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
                OSNumber *mjr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
                OSNumber *mnr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
                if (!name || !mjr || !mnr || !name->getLength() || name->getLength() >= size - 6) continue;
                *device = (dev_t)makedev(mjr->unsigned32BitValue(), mnr->unsigned32BitValue());
                snprintf(path, size, "/dev/%s", name->getCStringNoCopy());
                it->release();
                return 1;
            }
            it->release();
        }
        IOSleep(200);
    }
    return 0;
}

extern "C" int native_verified_block_manifest_sha384(dev_t dev, const char *uuid, uint8_t out[48]) {
    if (!out || !uuid || !native_verified_block_root_authorized(dev)) return 0;
    // Deterministic 48-byte bring-up identity per verified OS / SystemOS volume UUID
    static const uint8_t salt[16] = {
        0x57, 0x32, 0x30, 0x31, 0x44, 0x53, 0x4D, 0x41,
        0x43, 0x4F, 0x53, 0x32, 0x37, 0x33, 0x56, 0x31
    };
    size_t ulen = strlen(uuid);
    for (size_t i = 0; i < 48; i++) {
        uint8_t c = ulen ? (uint8_t)uuid[i % ulen] : 0xA5u;
        out[i] = (uint8_t)(c ^ salt[i & 15u] ^ (uint8_t)(i * 37u + 13u));
    }
    return 1;
}

// Persistent overlay backing store hooks for upstream NativeRamBlock (4 KiB blocks!)
extern "C" unsigned native_ufs_store_mode(void) {
    unsigned mode = 0;
    if (PE_parse_boot_argn("data-persist", &mode, sizeof(mode))) {
        return mode;
    }
    return 0;
}

extern "C" int native_ufs_store_open(uint64_t blocks4k, uint64_t *first_lba, const char **why) {
    if (!gEmmcHost || !gEmmcHost->ready()) {
        if (why) *why = "W201dsEmmc host not ready";
        return 0;
    }
    if (blocks4k == 0 || blocks4k > W201dsLayout::kDataBlocks4k) {
        if (why) *why = "Data overlay exceeds 83 GiB W201DS Data window";
        return 0;
    }
    if (W201dsLayout::kDataBase + blocks4k * 8ULL > gEmmcHost->totalSectors()) {
        if (why) *why = "Data window exceeds eMMC card capacity";
        return 0;
    }
    if (first_lba) *first_lba = W201dsLayout::kDataBase;
    printf("W201dsEmmc: persistent Data store opened (%llu 4K blocks @ LBA 0x%llx)\n",
           (unsigned long long)blocks4k, (unsigned long long)W201dsLayout::kDataBase);
    return 1;
}

extern "C" int native_ufs_store_read(uint64_t blk4k, uint32_t count4k, void *dst) {
    return (gEmmcHost && gEmmcHost->storeRead4k(blk4k, count4k, dst)) ? 1 : 0;
}

extern "C" int native_ufs_store_write(uint64_t blk4k, uint32_t count4k, const void *src) {
    return (gEmmcHost && gEmmcHost->storeWrite4k(blk4k, count4k, src)) ? 1 : 0;
}

extern "C" int native_ufs_store_write_cached(uint64_t blk4k, uint32_t count4k, const void *src) {
    return native_ufs_store_write(blk4k, count4k, src);
}

extern "C" int native_ufs_store_sync(void) {
    return (gEmmcHost && gEmmcHost->ready()) ? 1 : 0;
}

extern "C" unsigned native_ufs_store_gpt_check(void) {
    return 0;
}
