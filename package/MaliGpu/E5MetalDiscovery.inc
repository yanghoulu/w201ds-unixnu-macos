// SPDX-License-Identifier: BSD-2-Clause-Patent
// Opt-in Metal accelerator publication for E5MaliG1.
//
// macOS 27's IOGPU Metal discovery enumerates IOServiceMatching("IOAccelerator")
// (IOGraphicsFamily).  The original E5 iPadOS 17 path used IOAcceleratorES and
// OSKextLoadKextWithIdentifier("com.apple.iokit.IOGPUFamily").  Keep the same
// accelerator ABI, but select the accelerator base that this kernel provides;
// no iPadOS-only kext load is required.
extern "C" kmod_info_t g_kernel_kmod_info;
namespace E5MetalDiscovery {
class Meta;
static const OSMetaClass *meta;
static IOService *accelerator;
class Accelerator : public IOService {
public:
    Accelerator();
    const OSMetaClass *getMetaClass() const override { return meta; }
    OSObject *copyProperty(const OSSymbol *key) const override;
    OSObject *copyProperty(const OSString *key) const override;
    OSObject *copyProperty(const char *key) const override;
protected:
    ~Accelerator() override;
};
class Meta : public OSMetaClass {
public:
    static void *operator new(size_t, void *where) { return where; }
    Meta(const OSMetaClass *parent, const char *name)
        : OSMetaClass(name, parent, sizeof(IOService)) {}
    OSObject *alloc() const override { return new Accelerator; }
    void constructed() const { instanceConstructed(); }
    void destructed() const { instanceDestructed(); }
};
Accelerator::Accelerator() : IOService(meta) { static_cast<const Meta *>(meta)->constructed(); }
Accelerator::~Accelerator() { static_cast<const Meta *>(meta)->destructed(); }
extern "C" void proc_selfname(char *buf, int size);
static unsigned anyPropertyReads;
static unsigned metalPropertyReads;
static void notePropertyRead(const char *key) {
    if (!key) return;
    const bool metalKey = !strcmp(key, "MetalPluginName") ||
                          !strcmp(key, "MetalPluginClassName") ||
                          !strcmp(key, "NativeSandboxGrantProcess");
    const unsigned cap = metalKey ? 32u : 24u;
    const unsigned count = metalKey ? metalPropertyReads : anyPropertyReads;
    if (count < cap) {
        char who[24] = "?";
        proc_selfname(who, sizeof(who));
        note("E5METAPROP read=%s from=%s n=%u", key, who,
             metalKey ? metalPropertyReads + 1 : anyPropertyReads + 1);
    }
    if (metalKey) ++metalPropertyReads; else ++anyPropertyReads;
}
OSObject *Accelerator::copyProperty(const OSSymbol *key) const {
    notePropertyRead(key ? key->getCStringNoCopy() : nullptr);
    return IORegistryEntry::copyProperty(key);
}
OSObject *Accelerator::copyProperty(const OSString *key) const {
    notePropertyRead(key ? key->getCStringNoCopy() : nullptr);
    return IORegistryEntry::copyProperty(key);
}
OSObject *Accelerator::copyProperty(const char *key) const {
    notePropertyRead(key);
    return IORegistryEntry::copyProperty(key);
}
static void publish(IOService *gpu) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("e5-metal", &enabled, sizeof(enabled)) || enabled != 1) return;
    static bool attempted;
    if (attempted) return;
    attempted = true;

    const char *baseName = nullptr;
    const OSMetaClass *parent = nullptr;
    static const char *const candidates[] = {"IOAccelerator", "IOAcceleratorES"};
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        const char *candidate = candidates[i];
        const OSSymbol *name = OSSymbol::withCString(candidate);
        parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
        if (name) name->release();
        if (parent) {
            baseName = candidate;
            break;
        }
    }
    if (!parent) {
        note("E5METALREG FAIL accelerator base IOAccelerator/IOAcceleratorES");
        return;
    }
    if (parent->getClassSize() != sizeof(IOService)) {
        note("E5METALREG FAIL superclass %s size=%u expected=%u", baseName,
             parent->getClassSize(), (unsigned)sizeof(IOService));
        return;
    }

    // Preserve Apple's accelerator class name if present; IOGPU matches the
    // IOAccelerator base rather than the concrete class name.
    const OSSymbol *compat = OSSymbol::withCString("AGXAccelerator");
    const bool taken = compat && OSMetaClass::getMetaClassWithName(compat);
    if (compat) compat->release();
    const char *nameForABI = taken ? "NativeE5Accelerator" : "AGXAccelerator";
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        note("E5METALREG FAIL preModLoad base=%s", baseName);
        return;
    }
    alignas(16) static unsigned char storage[sizeof(Meta)];
    meta = new (static_cast<void *>(storage)) Meta(parent, nameForABI);
    kern_return_t result = OSMetaClass::postModLoad(handle);
    if (result) {
        note("E5METALREG FAIL registration=%x base=%s", result, baseName);
        return;
    }
    accelerator = static_cast<IOService *>(meta->alloc());
    if (!accelerator || !accelerator->init()) {
        if (accelerator) accelerator->release();
        accelerator = nullptr;
        note("E5METALREG FAIL allocation base=%s", baseName);
        return;
    }
    // The plugin runs in WindowServer and its bridge opens E5MaliG1 from there.
    // Match Macos27Services' AKS sandbox-grant convention for the macOS
    // processes that discover Metal; the iPadOS names are not present here.
    static const char clients[] =
        "WindowServer,WebKit.GPU,com.apple.WebKit.GPU,replayd";
    gpu->setProperty("NativeSandboxGrantProcess", clients);
    accelerator->setProperty("MetalPluginName", "NativeE5Metal");
    accelerator->setProperty("MetalPluginClassName", "NativeE5MetalDevice");
    accelerator->setProperty("NativeSandboxGrantProcess", clients);
    if (!accelerator->attach(gpu)) {
        accelerator->release();
        accelerator = nullptr;
        note("E5METALREG FAIL attach");
        return;
    }
    const bool registered = accelerator->registerService();
    note("E5METALREG PASS base=%s class=%s plugin=NativeE5Metal entry=NativeE5MetalDevice registered=%d",
         baseName, nameForABI, registered ? 1 : 0);
}
} // namespace E5MetalDiscovery
