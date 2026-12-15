// SPDX-License-Identifier: BSD-2-Clause-Patent
// Late-metaclass storage bootstrap for W201DS macOS 27.3 (xnu-12377).
// Invoked from bsd_init() right after vfsinit() before IOFindBSDRoot().
#include <IOKit/IOService.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern "C" int printf(const char *fmt, ...);
extern kmod_info_t g_kernel_kmod_info;

extern "C" void source_storage_base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void source_storage_emmc_init(void) __asm__("__GLOBAL__sub_I_W201dsEmmc.cpp");
extern "C" void source_storage_ram_init(void)  __asm__("__GLOBAL__sub_I_NativeRamBlock.cpp");
extern "C" IOService *w201ds_emmc_create(void);

namespace {
const OSMetaClass *gStorageParent = nullptr;
IOService *gEmmcDriver = nullptr;
uint32_t gStarted = 0;
}

extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!gStorageParent) {
        panic("W201DS SourceStorage: base registered before IOStorageFamily");
    }
    return gStorageParent;
}

extern "C" void native_source_storage_start(void) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("w201ds-emmc", &enabled, sizeof(enabled)) || enabled != 1) {
        return;
    }
    if (__atomic_exchange_n(&gStarted, 1, __ATOMIC_ACQ_REL)) {
        return;
    }

    printf("W201DS SourceStorage: loading IOStorageFamily + APFS...\n");
    OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    if (status != kOSReturnSuccess) {
        panic("W201DS SourceStorage: IOStorageFamily load failed 0x%x", status);
    }

    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    gStorageParent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    if (!gStorageParent || gStorageParent->getClassSize() != sizeof(IOBlockStorageDevice)) {
        panic("W201DS SourceStorage: IOBlockStorageDevice ABI size mismatch (%u vs %lu)",
              gStorageParent ? gStorageParent->getClassSize() : 0, sizeof(IOBlockStorageDevice));
    }

    status = OSKextLoadKextWithIdentifier("com.apple.filesystems.apfs");
    if (status != kOSReturnSuccess) {
        panic("W201DS SourceStorage: APFS load failed 0x%x", status);
    }

    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        panic("W201DS SourceStorage: preModLoad failed");
    }
    source_storage_base_init();
    source_storage_emmc_init();
    source_storage_ram_init();
    status = OSMetaClass::postModLoad(handle);
    if (status != kOSReturnSuccess) {
        panic("W201DS SourceStorage: postModLoad failed 0x%x", status);
    }

    OSDictionary *matching = IOService::serviceMatching("IOPlatformExpertDevice");
    IOService *provider = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    if (matching) matching->release();
    if (!provider) {
        panic("W201DS SourceStorage: IOPlatformExpertDevice unavailable");
    }

    gEmmcDriver = w201ds_emmc_create();
    if (!gEmmcDriver) {
        panic("W201DS SourceStorage: failed to allocate W201dsEmmc");
    }
    if (!gEmmcDriver->init() || !gEmmcDriver->attach(provider) || !gEmmcDriver->start(provider)) {
        printf("W201DS SourceStorage: WARNING W201dsEmmc start failed\n");
    } else {
        printf("W201DS SourceStorage: W201dsEmmc started!\n");
    }

    // Start upstream NativeRamBlock if PackedRAMDisk/RAMDisk seed is present in ADT
    IORegistryEntry *dtMap = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
    const bool hasSeed = dtMap && (dtMap->getProperty("PackedRAMDisk") || dtMap->getProperty("RAMDisk"));
    OSSafeReleaseNULL(dtMap);
    if (hasSeed) {
        printf("W201DS SourceStorage: starting NativeRamBlock Data seed...\n");
        IOService *disk = OSDynamicCast(IOService, OSMetaClass::allocClassWithName("NativeRamBlock"));
        if (!disk || !disk->init() || !disk->attach(provider) || !disk->start(provider)) {
            printf("W201DS SourceStorage: WARNING NativeRamBlock start failed\n");
        } else {
            printf("W201DS SourceStorage: NativeRamBlock Data seed started!\n");
        }
    }

    provider->release();
    printf("W201DS SourceStorage: complete\n");
}
