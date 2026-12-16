// SPDX-License-Identifier: BSD-2-Clause-Patent
// W201DS macOS 27.3 OS services bootstrap:
//   - AppleKeyStore (aks=1 aks-sls=3) + NativeSandboxGrantProcess
//   - SoftwareAES (IOAESAccelerator)
//   - RAM NVRAM controller (/options restored to IODTNVRAM)
//   - Virtual Ethernet en0 (IOEthernetController -> clocksyncd -> WindowServer)
//   - GopDisplay (IOMobileFramebufferLegacy -> 0xB0000000 1200x1920@60Hz)
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IONVRAM.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IOService.h>
#include <IOKit/nvram/IONVRAMController.h>
#include <libkern/libkern.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>

#include "W201dsHwBus.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" void tb710fu_aks_meta_init(void) __asm__("__GLOBAL__sub_I_NativeKeyStoreEvents.cpp");
extern "C" void tb710fu_aes_meta_init(void) __asm__("__GLOBAL__sub_I_NativeAES.cpp");
extern "C" IOService *native_keyevents_allocate(void);
extern "C" IOService *native_aes_allocate(void);
extern "C" void tb710fu_ethernet_probe(void);
extern "C" void native_tb710fu_gop_display_start(void);
extern "C" void w201ds_mali_probe(void);
extern "C" int e5_mali_g1_start(void *providerService);
extern "C" volatile uint32_t native_aes_kat_status;
extern "C" volatile uint32_t native_aes_registered;
extern "C" volatile uint32_t native_aes_interface_status;

class Tb710fuRamNVRAMController : public IONVRAMController
{
    OSDeclareDefaultStructors(Tb710fuRamNVRAMController);

    uint8_t *fBuf = nullptr;
    size_t fSize = 0;

public:
    bool initWithBuffer(const void *initialData, size_t initialLen, size_t bankSize)
    {
        if (!IONVRAMController::init() || bankSize == 0) {
            return false;
        }
        fBuf = static_cast<uint8_t *>(IOMallocData(bankSize));
        if (!fBuf) {
            return false;
        }
        memset(fBuf, 0, bankSize);
        if (initialData && initialLen) {
            const size_t n = initialLen < bankSize ? initialLen : bankSize;
            memcpy(fBuf, initialData, n);
        }
        fSize = bankSize;
        return true;
    }

    void free() override
    {
        if (fBuf) {
            IOFreeData(fBuf, fSize);
            fBuf = nullptr;
            fSize = 0;
        }
        IONVRAMController::free();
    }

    IOReturn select(uint32_t bank) override
    {
        return bank == 0 ? kIOReturnSuccess : kIOReturnBadArgument;
    }

    IOReturn eraseBank() override
    {
        if (!fBuf) {
            return kIOReturnNotReady;
        }
        memset(fBuf, 0, fSize);
        return kIOReturnSuccess;
    }

    void sync() override {}

    IOReturn read(IOByteCount offset, UInt8 *buffer, IOByteCount length) override
    {
        if (!fBuf || !buffer || offset > fSize || length > fSize - offset) {
            return kIOReturnBadArgument;
        }
        memcpy(buffer, fBuf + offset, length);
        return kIOReturnSuccess;
    }

    IOReturn write(IOByteCount offset, UInt8 *buffer, IOByteCount length) override
    {
        if (!fBuf || !buffer || offset > fSize || length > fSize - offset) {
            return kIOReturnBadArgument;
        }
        memcpy(fBuf + offset, buffer, length);
        return kIOReturnSuccess;
    }
};

OSDefineMetaClassAndStructors(Tb710fuRamNVRAMController, IONVRAMController);

namespace {
uint32_t gServicesStarted = 0;
const OSMetaClass *gAesParent = nullptr;

void installRamNvram(IOService *resources)
{
    OSDictionary *nvramMatch = IOService::serviceMatching("IODTNVRAM");
    IOService *nvramSvc = nvramMatch ? IOService::waitForMatchingService(nvramMatch, 1000000000ULL) : nullptr;
    if (nvramMatch) {
        nvramMatch->release();
    }
    IODTNVRAM *nvram = OSDynamicCast(IODTNVRAM, nvramSvc);
    IORegistryEntry *dtRoot = IORegistryEntry::fromPath("/", gIODTPlane);
    if (dtRoot && nvram) {
        IORegistryEntry *dtOptions = dtRoot->childFromPath("options", gIODTPlane);
        bool replaced = false;
        if (dtOptions && dtOptions != nvram) {
            dtOptions->detachFromParent(dtRoot, gIODTPlane);
            replaced = true;
        }
        if (dtOptions) {
            dtOptions->release();
        }
        if (!nvram->inPlane(gIODTPlane)) {
            nvram->attachToParent(dtRoot, gIODTPlane);
            nvram->setName("options", gIODTPlane);
        }
        printf("W201DS Services: IODeviceTree:/options restored to IODTNVRAM (%p, replaced=%d)\n",
               nvram, replaced ? 1 : 0);
    }
    if (dtRoot) {
        dtRoot->release();
    }

    if (nvram && resources) {
        size_t bankSize = 8192;
        const void *proxyBytes = nullptr;
        size_t proxyLen = 0;
        IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
        if (chosen) {
            if (OSData *sz = OSDynamicCast(OSData, chosen->getProperty("nvram-bank-size"))) {
                if (sz->getLength() == 4) {
                    uint32_t v = 0;
                    memcpy(&v, sz->getBytesNoCopy(), 4);
                    if (v >= 4096 && v <= 65536) {
                        bankSize = v;
                    }
                }
            }
            if (OSData *px = OSDynamicCast(OSData, chosen->getProperty("nvram-proxy-data"))) {
                proxyBytes = px->getBytesNoCopy();
                proxyLen = px->getLength();
            }
        }
        Tb710fuRamNVRAMController *ctrl = new Tb710fuRamNVRAMController;
        if (ctrl && ctrl->initWithBuffer(proxyBytes, proxyLen, bankSize)) {
            ctrl->setName("Tb710fuRamNVRAMController");
            if (ctrl->attach(resources) && ctrl->start(resources)) {
                ctrl->registerService();
                nvram->registerNVRAMController(ctrl);
                printf("W201DS Services: RAM NVRAM controller registered (%zu bytes, proxy=%zu)\n",
                       bankSize, proxyLen);
            } else {
                printf("W201DS Services: RAM NVRAM controller attach/start failed\n");
            }
        }
        if (ctrl) {
            ctrl->release();
        }
        if (chosen) {
            chosen->release();
        }
    }
    if (nvramSvc) {
        nvramSvc->release();
    }
}

int boardHaltRestart(unsigned int type)
{
    const bool shuttingDown = (type == kPEHaltCPU);
    if (shuttingDown) {
        w201ds_pmic_poweroff();
    } else {
        w201ds_pmic_reboot();
    }
    return 0;
}

void installBoardHaltRestart()
{
    if (!w201ds_adi_init()) {
        printf("W201DS Services: ADI map failed; PE_halt_restart unchanged\n");
        return;
    }
    PE_halt_restart = boardHaltRestart;
    printf("W201DS Services: UMP9620 ADI PE_halt_restart installed\n");
}
} // namespace

extern "C" const OSMetaClass *native_tb710fu_aes_parent(void)
{
    if (!gAesParent) {
        panic("W201DS Services: IOAESAccelerator parent not resolved before NativeAES metaclass init");
    }
    return gAesParent;
}

extern "C" void native_tb710fu_services_start(void)
{
    if (__atomic_exchange_n(&gServicesStarted, 1u, __ATOMIC_ACQ_REL)) {
        return;
    }

    installBoardHaltRestart();

    /* Load IOCryptoAcceleratorFamily first so IOAESAccelerator metaclass is live. */
    OSReturn aesLoad = OSKextLoadKextWithIdentifier("com.apple.iokit.IOCryptoAcceleratorFamily");
    const OSSymbol *aesName = OSSymbol::withCString("IOAESAccelerator");
    const OSMetaClass *aesMeta = aesName ? OSMetaClass::getMetaClassWithName(aesName) : nullptr;
    if (aesName) {
        aesName->release();
    }
    uint32_t aesSize = aesMeta ? aesMeta->getClassSize() : 0u;
    printf("W201DS Services: IOAESAccelerator load=%x meta=%p size=0x%x\n",
           aesLoad, aesMeta, aesSize);
    bool aesParentOk = (aesMeta != nullptr && aesSize == 0x120u);
    if (aesParentOk) {
        gAesParent = aesMeta;
    }

    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        printf("W201DS Services: preModLoad failed\n");
        return;
    }
    tb710fu_aks_meta_init();
    if (aesParentOk) {
        tb710fu_aes_meta_init();
    }
    OSReturn status = OSMetaClass::postModLoad(handle);
    if (status != kOSReturnSuccess) {
        printf("W201DS Services: postModLoad failed %x\n", status);
        return;
    }

    OSDictionary *matching = IOService::serviceMatching("IOResources");
    IOService *resources = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    if (matching) {
        matching->release();
    }
    if (!resources) {
        printf("W201DS Services: IOResources unavailable\n");
        return;
    }

    installRamNvram(resources);

    if (IOService *aks = native_keyevents_allocate()) {
        const char *step = !aks->init() ? "init" : !aks->attach(resources) ? "attach" :
                           !aks->start(resources) ? "start" : nullptr;
        if (step == nullptr) {
            aks->setProperty("NativeSandboxGrantProcess",
                             "contextstored,ContextStoreAgen,linkd,securityd,trustd,airportd,"
                             "bluetoothd,wifip2pd,audiomxd,pboard,LockScreen");
        }
        printf("W201DS Services: AppleKeyStore %s\n", step ? step : "started");
    } else {
        printf("W201DS Services: AppleKeyStore alloc failed\n");
    }

    if (aesParentOk) {
        if (IOService *aes = native_aes_allocate()) {
            const char *step = !aes->init() ? "init" : !aes->attach(resources) ? "attach" :
                               !aes->start(resources) ? "start" : nullptr;
            printf("W201DS Services: SoftwareAES %s kat=%u reg=%u iface=%u\n",
                   step ? step : "started",
                   native_aes_kat_status, native_aes_registered, native_aes_interface_status);
        } else {
            printf("W201DS Services: SoftwareAES alloc failed\n");
        }
    }

    /* Virtual Ethernet en0 for IOTimeSyncFamily / clocksyncd / WindowServer. */
    tb710fu_ethernet_probe();

    /* GopDisplay (gated by boot-arg tb710fu-gop=1): IOMobileFramebufferLegacy -> 0xB0000000. */
    native_tb710fu_gop_display_start();

    /* Stage 5A-4 hardware peripherals (each independently gated by boot-arg). */
    w201ds_battery_probe();
    w201ds_usb_probe();
    w201ds_touch_probe();
    w201ds_mali_probe();
    /* Full imported Mali-G57 kernel service; inert unless the e5-mali-g1
     * boot argument is present. The probe above remains the low-risk
     * identity check until the full service is validated. */
    e5_mali_g1_start(IOService::getPlatform());

    resources->release();
}
