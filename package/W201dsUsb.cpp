// SPDX-License-Identifier: BSD-2-Clause-Patent
// ZTE W201DS (UMS9620-AB) Synopsys DWC3 USB 3.0 xHCI Host driver for macOS 27.3.
//
// Adopts the live prelinked AppleUSBXHCI metaclass & 427-slot vtable at runtime
// (same arm64e PAC pattern proven in Tb710fuEthernet.cpp), switches DWC3 @ 0x25100000
// to Host mode, enables UMP9620 Type-C Rp + SGM41513 5V OTG boost (when no charger is
// attached), and routes GIC SPI 0x8e (INTID 174) via armcpu_spi_attach.
//
// Gated by boot-arg `w201ds-usb=1` (0 disables).
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <kern/thread.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/libkern.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <ptrauth.h>
#include <stdint.h>
#include <string.h>

#include "W201dsHwBus.h"
#include "W201dsUsbXhciSlots.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" IOReturn armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *),
                                      void *context, uint32_t *readback, uint64_t *router);
extern "C" IOReturn armcpu_spi_mask(uint32_t intid, bool masked);

extern "C" {
volatile uint32_t w201ds_usb_stats[16] = {0};
}

namespace {

constexpr uint64_t kDwc3PhysBase       = 0x25100000ULL;
constexpr uint64_t kDwc3XhciSize       = 0x00008000ULL;
constexpr uint64_t kDwc3GlobalBase     = 0x2510C000ULL;
constexpr uint32_t kDwc3IrqIntId       = 0x8EU + 32U; // DT SPI 0x8e -> GIC INTID 174

// UMP9620 Type-C block (ADI 0x380)
constexpr uint16_t kTypecEn            = 0x0380U;
constexpr uint16_t kTypecMode          = 0x0384U;

// SGM41513 / BQ2560x charger I2C (0x222a0000)
constexpr uint8_t  kSgm41513Addr       = 0x1AU;
constexpr uint8_t  kBq2560xAddr        = 0x6BU;

constexpr uint16_t kMetaClassBaseDiv   = 0xCDA1U; // "_ZTV15OSMetaClassBase"
constexpr unsigned kSlotGetMetaClass   = 7U;      // 0xfffc
constexpr unsigned kSlotDesiredPower   = 292U;    // 0x4c77 XHCI_DESIRED_POWER
constexpr unsigned kSlotRead64         = 419U;    // 0xe26f XHCI_READ64
constexpr unsigned kSlotWrite64        = 421U;    // 0x6089 XHCI_WRITE64

inline void barrier() { __asm__ volatile("dsb sy" ::: "memory"); }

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

} // namespace

class W201dsUsbHostNub;
static W201dsUsbHostNub *volatile gActiveNub = nullptr;
static bool gIrqAttached = false;

class W201dsUsbHostNub : public IOService {
    OSDeclareDefaultStructors(W201dsUsbHostNub)

    IOInterruptAction fAction  = nullptr;
    OSObject         *fTarget  = nullptr;
    void             *fRefcon  = nullptr;
    bool              fEnabled = false;

    static void onPrimaryIrq(void *)
    {
        W201dsUsbHostNub *self = gActiveNub;
        w201ds_usb_stats[11] = w201ds_usb_stats[11] + 1;
        if (self && self->fAction) {
            self->fAction(self->fTarget, self->fRefcon, self, 0);
        }
    }

    void updateMask()
    {
        if (gActiveNub == this) {
            armcpu_spi_mask(kDwc3IrqIntId, !fEnabled);
        }
    }

public:
    static void route(W201dsUsbHostNub *nub)
    {
        armcpu_spi_mask(kDwc3IrqIntId, true);
        gActiveNub = nub;
        __asm__ volatile("dmb ish" ::: "memory");
        if (nub) {
            nub->updateMask();
        }
    }

    IOReturn getInterruptType(int source, int *type) override
    {
        if (source != 0 || !type) {
            return kIOReturnNoInterrupt;
        }
        *type = kIOInterruptTypeLevel;
        return kIOReturnSuccess;
    }

    IOReturn registerInterrupt(int source, OSObject *owner, IOInterruptAction handler, void *context) override
    {
        if (source != 0 || !handler) {
            return kIOReturnNoInterrupt;
        }
        if (fAction) {
            return kIOReturnNoResources;
        }
        fTarget  = owner;
        fRefcon  = context;
        fAction  = handler;
        fEnabled = false;
        __asm__ volatile("dmb ish" ::: "memory");
        if (!gIrqAttached) {
            if (armcpu_spi_attach(kDwc3IrqIntId, false, onPrimaryIrq, nullptr, nullptr, nullptr) != kIOReturnSuccess) {
                fAction = nullptr;
                return kIOReturnNoResources;
            }
            gIrqAttached = true;
        }
        updateMask();
        return kIOReturnSuccess;
    }

    IOReturn unregisterInterrupt(int source) override
    {
        if (source != 0) {
            return kIOReturnNoInterrupt;
        }
        fEnabled = false;
        updateMask();
        fAction = nullptr;
        fTarget = nullptr;
        fRefcon = nullptr;
        return kIOReturnSuccess;
    }

    IOReturn enableInterrupt(int source) override
    {
        if (source != 0) {
            return kIOReturnNoInterrupt;
        }
        fEnabled = true;
        updateMask();
        return kIOReturnSuccess;
    }

    IOReturn disableInterrupt(int source) override
    {
        if (source != 0) {
            return kIOReturnNoInterrupt;
        }
        fEnabled = false;
        updateMask();
        return kIOReturnSuccess;
    }
};

OSDefineMetaClassAndStructors(W201dsUsbHostNub, IOService)

namespace {

struct W201dsXhciObj {
    uint8_t familyStorage[W201DS_XHCI_INSTANCE_SIZE];
};

class W201dsXhciMetaClass final : public OSMetaClass {
public:
    static void *operator new(size_t, void *p) noexcept { return p; }
    W201dsXhciMetaClass(const char *name, const OSMetaClass *superClass, unsigned int size)
        : OSMetaClass(name, superClass, size) {}
    OSObject *alloc() const override { return nullptr; }
};

alignas(W201dsXhciMetaClass) unsigned char gXhciMetaStorage[sizeof(W201dsXhciMetaClass)];
const OSMetaClass *gXhciMeta = nullptr;
uint64_t gAdoptedXhciVtable[W201DS_XHCI_SLOT_COUNT];

void installXhciOverride(unsigned slot, void *fn)
{
    uint16_t div = w201ds_xhci_slot_diversity[slot];
    void *raw = ptrauth_strip(fn, ptrauth_key_function_pointer);
    void *signedPtr = ptrauth_sign_unauthenticated(
        raw,
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator((void *)&gAdoptedXhciVtable[slot], div));
    gAdoptedXhciVtable[slot] = (uint64_t)(uintptr_t)signedPtr;
}

const OSMetaClass *xhci_getMetaClass(const void *)
{
    return gXhciMeta;
}

uint32_t xhci_desiredPower(void *)
{
    // Keep xHCI controller in kPowerStateOn (3) while host mode is active
    return 3U;
}

uint64_t xhci_read64(void *, void *base, uint32_t offset)
{
    volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
    uint64_t low = at[0];
    return low | (static_cast<uint64_t>(at[1]) << 32);
}

void xhci_write64(void *, void *base, uint32_t offset, uint64_t value)
{
    volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
    at[1] = static_cast<uint32_t>(value >> 32);
    barrier();
    at[0] = static_cast<uint32_t>(value);
    barrier();
}

uint8_t gOtgChgAddr = 0;

void enableOtgBoostIfSafe()
{
    // Advertise Type-C Source (Rp) on UMP9620 typec@380
    if (w201ds_adi_init()) {
        uint16_t mode = w201ds_adi_read16(kTypecMode);
        uint16_t en   = w201ds_adi_read16(kTypecEn);
        if (mode != 0xFFFFU && en != 0xFFFFU) {
            mode = static_cast<uint16_t>((mode & ~0x0003U) | 0x0001U); // SRC
            en   = static_cast<uint16_t>(en & ~0x0010U);
            w201ds_adi_write16(kTypecMode, mode);
            w201ds_adi_write16(kTypecEn, en);
        }
    }

    // Only touch AP-AHB I2C6 charger if w201ds-i2c=1 is enabled
    uint32_t useI2c = 0;
    if (!PE_parse_boot_argn("w201ds-i2c", &useI2c, sizeof(useI2c)) || useI2c != 1) {
        return;
    }
    // Probe SGM41513 (0x1a) or BQ2560x (0x6b)
    uint8_t reg08 = 0, reg01 = 0;
    if (w201ds_i2c_read8(kSgm41513Addr, 0x08, &reg08)) {
        gOtgChgAddr = kSgm41513Addr;
    } else if (w201ds_i2c_read8(kBq2560xAddr, 0x08, &reg08)) {
        gOtgChgAddr = kBq2560xAddr;
    }
    if (gOtgChgAddr == 0) {
        return;
    }
    // Only turn on 5V OTG boost when external charger is NOT plugged in (PG_STAT bit 2 == 0)
    if ((reg08 & 0x04U) != 0) {
        printf("W201DS USB: external VBUS present (reg08=0x%02x), keeping OTG boost off\n", reg08);
        return;
    }
    if (w201ds_i2c_read8(gOtgChgAddr, 0x01, &reg01)) {
        uint8_t next = static_cast<uint8_t>((reg01 & ~0x10U) | 0x20U | 0x40U); // OTG_CONFIG=1, CHG=0, WD_RST=1
        if (w201ds_i2c_write8(gOtgChgAddr, 0x01, next)) {
            w201ds_usb_stats[2] = 1;
            printf("W201DS USB: enabled 5V OTG boost on charger 0x%02x (reg01 0x%02x -> 0x%02x)\n",
                   gOtgChgAddr, reg01, next);
        }
    }
}

void otgKeepaliveThread(void *, wait_result_t)
{
    for (;;) {
        IOSleep(10000);
        if (gOtgChgAddr == 0) {
            break;
        }
        uint8_t reg01 = 0;
        if (w201ds_i2c_read8(gOtgChgAddr, 0x01, &reg01)) {
            if ((reg01 & 0x20U) != 0) {
                w201ds_i2c_write8(gOtgChgAddr, 0x01, static_cast<uint8_t>(reg01 | 0x40U));
            }
        }
    }
    thread_terminate(current_thread());
}

void usbWorker(void *, wait_result_t)
{
    IOSleep(4000);
    w201ds_usb_stats[0] = 1;

    // 1. Enable IPA-APB USB3 clock gates (0x25000000 + 0x1000 atomic SET bits 0|1|2) then map DWC3 globals @ 0x2510C000
    IOMemoryDescriptor *ipaDesc = IOMemoryDescriptor::withPhysicalAddress(
        0x25000000ULL, 0x3000ULL, kIODirectionInOut);
    IOMemoryMap *ipaMap = ipaDesc ? ipaDesc->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(ipaDesc);
    if (ipaMap && ipaMap->getVirtualAddress()) {
        volatile uint32_t *ipaSet = reinterpret_cast<volatile uint32_t *>(ipaMap->getVirtualAddress() + 0x1000U);
        *ipaSet = 0x7U;
        barrier();
        IODelay(20);
        ipaMap->release();
    } else {
        OSSafeReleaseNULL(ipaMap);
    }

    IOMemoryDescriptor *gDesc = IOMemoryDescriptor::withPhysicalAddress(
        kDwc3GlobalBase, 0x1000ULL, kIODirectionInOut);
    IOMemoryMap *gMap = gDesc ? gDesc->map(kIOMapInhibitCache) : nullptr;
    OSSafeReleaseNULL(gDesc);
    if (!gMap || !gMap->getVirtualAddress()) {
        OSSafeReleaseNULL(gMap);
        w201ds_usb_stats[0] = 0xFFFFFFF1U;
        printf("W201DS USB: DWC3 global map failed\n");
        thread_terminate(current_thread());
        return;
    }

    volatile uint32_t *gRegs = reinterpret_cast<volatile uint32_t *>(gMap->getVirtualAddress());
    uint32_t id = gRegs[0x120U / 4U];
    w201ds_usb_stats[1] = id;
    printf("W201DS USB: DWC3 GSNPSID=0x%08x\n", id);
    uint32_t idHi = id & 0xFFFF0000U;
    if (idHi != 0x55330000U && idHi != 0x33310000U && idHi != 0x33320000U) {
        gMap->release();
        w201ds_usb_stats[0] = 0xFFFFFFF2U;
        printf("W201DS USB: unexpected DWC3 ID, skipping xHCI bring-up\n");
        thread_terminate(current_thread());
        return;
    }

    // 2. Enable Type-C Source (Rp) + 5V OTG boost (safe when no charger attached)
    enableOtgBoostIfSafe();

    // 3. Soft-reset DWC3 core & switch GCTL PRTCAPDIR -> Host (1)
    volatile uint32_t *gctl = &gRegs[0x110U / 4U];
    *gctl = *gctl | (1U << 11);
    barrier();
    IOSleep(50);
    *gctl = *gctl & ~(1U << 11);
    barrier();
    *gctl = (*gctl & ~(3U << 12)) | (1U << 12); // PRTCAPDIR = 1 (Host)
    barrier();
    // Clear U2_SUSPHY / ENBLSLPM / U3_SUSPHY quirks
    gRegs[0x200U / 4U] = gRegs[0x200U / 4U] & ~((1U << 6) | (1U << 8));
    gRegs[0x2C0U / 4U] = gRegs[0x2C0U / 4U] & ~(1U << 17);
    barrier();
    gMap->release();
    w201ds_usb_stats[0] = 2;

    // 4. Load AppleUSBXHCI and adopt its live 427-slot vtable
    const OSMetaClass *xhciMeta = findMetaClass("AppleUSBXHCI");
    if (!xhciMeta) {
        OSReturn loaded = OSKextLoadKextWithIdentifier("com.apple.driver.usb.AppleUSBXHCI");
        printf("W201DS USB: AppleUSBXHCI load=%x\n", loaded);
        xhciMeta = findMetaClass("AppleUSBXHCI");
    }
    if (!xhciMeta || xhciMeta->getClassSize() != W201DS_XHCI_INSTANCE_SIZE) {
        printf("W201DS USB: AppleUSBXHCI metaclass missing or size mismatch (%p, 0x%x)\n",
               (const void *)xhciMeta, xhciMeta ? xhciMeta->getClassSize() : 0U);
        w201ds_usb_stats[0] = 0xFFFFFFF3U;
        thread_terminate(current_thread());
        return;
    }

    uintptr_t slide = (uintptr_t)xhciMeta - W201DS_XHCI_METACLASS_VA;
    uintptr_t liveVtableAddr = W201DS_XHCI_VTABLE_VA + slide;
    uintptr_t c2Addr         = W201DS_XHCI_C2_VA + slide;
    if ((slide & 0x3FFFULL) != 0 || !canonicalKernelVa(liveVtableAddr) || !canonicalKernelVa(c2Addr)) {
        printf("W201DS USB: invalid slide=%llx\n", (unsigned long long)slide);
        w201ds_usb_stats[0] = 0xFFFFFFF4U;
        thread_terminate(current_thread());
        return;
    }

    const volatile uint64_t *liveVtable = reinterpret_cast<const volatile uint64_t *>(liveVtableAddr);
    for (unsigned s = 0; s < W201DS_XHCI_SLOT_COUNT; ++s) {
        uint16_t div = w201ds_xhci_slot_diversity[s];
        void *resigned = ptrauth_auth_and_resign(
            (void *)(uintptr_t)liveVtable[s],
            ptrauth_key_function_pointer,
            ptrauth_blend_discriminator((void *)(uintptr_t)&liveVtable[s], div),
            ptrauth_key_function_pointer,
            ptrauth_blend_discriminator((void *)&gAdoptedXhciVtable[s], div));
        gAdoptedXhciVtable[s] = (uint64_t)(uintptr_t)resigned;
    }

    void *modHandle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    W201dsXhciMetaClass *metaObj = new (gXhciMetaStorage) W201dsXhciMetaClass(
        "W201dsDwc3Xhci", xhciMeta, static_cast<unsigned int>(sizeof(W201dsXhciObj)));
    OSMetaClass::postModLoad(modHandle);
    gXhciMeta = metaObj;

    installXhciOverride(kSlotGetMetaClass, (void *)&xhci_getMetaClass);
    installXhciOverride(kSlotDesiredPower, (void *)&xhci_desiredPower);
    installXhciOverride(kSlotRead64,       (void *)&xhci_read64);
    installXhciOverride(kSlotWrite64,      (void *)&xhci_write64);

    // 5. Create USB Host Nub (0x25100000..0x25108000, GIC SPI 0x8e = INTID 174)
    W201dsUsbHostNub *nub = OSTypeAlloc(W201dsUsbHostNub);
    IODeviceMemory *range = IODeviceMemory::withRange(kDwc3PhysBase, kDwc3XhciSize);
    const OSObject *rangeObj = range;
    OSArray *ranges = rangeObj ? OSArray::withObjects(&rangeObj, 1) : nullptr;
    uint32_t busZero = 0;
    OSData *busNum = OSData::withBytes(&busZero, sizeof(busZero));

    bool started = false;
    if (nub && nub->init() && ranges && busNum) {
        nub->setDeviceMemory(ranges);
        nub->setName("usb-host0");
        nub->setProperty("bus-number", busNum);
        if (nub->attach(IOService::getPlatform())) {
            nub->registerService();
            W201dsUsbHostNub::route(nub);

            W201dsXhciObj *obj = reinterpret_cast<W201dsXhciObj *>(OSObject::operator new(sizeof(W201dsXhciObj)));
            if (obj) {
                memset(obj, 0, sizeof(W201dsXhciObj));
                typedef void (*C2Fn)(void *, const OSMetaClass *);
                C2Fn c2 = reinterpret_cast<C2Fn>(
                    ptrauth_sign_unauthenticated((void *)c2Addr, ptrauth_key_function_pointer, 0));
                c2(obj, gXhciMeta);
                void *signedVptr = ptrauth_sign_unauthenticated(
                    (void *)gAdoptedXhciVtable,
                    ptrauth_key_cxx_vtable_pointer,
                    ptrauth_blend_discriminator((void *)obj, kMetaClassBaseDiv));
                memcpy(obj, &signedVptr, sizeof(signedVptr));

                IOService *svc = reinterpret_cast<IOService *>(obj);
                if (svc->init() && svc->attach(nub)) {
                    started = svc->start(nub);
                    if (!started) {
                        svc->detach(nub);
                    }
                }
                svc->release();
            }
        }
    }
    OSSafeReleaseNULL(busNum);
    OSSafeReleaseNULL(ranges);
    OSSafeReleaseNULL(range);

    if (started) {
        w201ds_usb_stats[0] = 4;
        printf("W201DS USB: AppleUSBXHCI started on DWC3 @ 0x%llx (IRQ %u)\n",
               (unsigned long long)kDwc3PhysBase, kDwc3IrqIntId);
        if (w201ds_usb_stats[2] == 1) {
            thread_t kt = nullptr;
            if (kernel_thread_start(otgKeepaliveThread, nullptr, &kt) == KERN_SUCCESS) {
                thread_deallocate(kt);
            }
        }
    } else {
        w201ds_usb_stats[0] = 0xFFFFFFF5U;
        printf("W201DS USB: AppleUSBXHCI start failed\n");
        if (nub) {
            W201dsUsbHostNub::route(nullptr);
            nub->terminate(kIOServiceSynchronous);
            nub->release();
        }
    }
    thread_terminate(current_thread());
}

} // namespace

extern "C" void w201ds_usb_probe(void)
{
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("w201ds-usb", &enabled, sizeof(enabled)) || enabled == 0) {
        return;
    }
    thread_t th = nullptr;
    if (kernel_thread_start(usbWorker, nullptr, &th) == KERN_SUCCESS) {
        thread_deallocate(th);
    }
}
