// SPDX-License-Identifier: BSD-2-Clause-Patent
// Opt-in Metal accelerator publication for E5MaliG1.
//
// macOS 27.3's IOGPU Metal discovery uses the original IOAcceleratorES path
// (IOAcceleratorES -> MetalPluginName -> NSBundle -> principal class ->
// initWithAcceleratorPort:), the same discovery the validated macOS Adreno
// Metal reference uses.  Publishing a plain IOGraphicsFamily IOAccelerator
// left the accelerator invisible to WindowServer (observed through metal9:
// E5METALREG PASS but zero "E5MALI1 client up" entries in the serial log).
// Prefer IOAcceleratorES; keep IOAccelerator only as a fallback.
extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" kern_return_t OSKextLoadKextWithIdentifier(const char *);
namespace E5MetalDiscovery {
class Meta;
static const OSMetaClass *meta;
static IOService *accelerator;
class Accelerator : public IOService {
public:
    Accelerator();
    const OSMetaClass *getMetaClass() const override { return meta; }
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
static void publish(IOService *gpu) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("e5-metal", &enabled, sizeof(enabled)) || enabled != 1) return;
    static bool attempted;
    if (attempted) return;
    attempted = true;

    static const char *const candidates[] = {"IOAcceleratorES", "IOAccelerator"};
    const OSMetaClass *parent = nullptr;
    const char *baseName = nullptr;

    // Resolve a prelinked class first.  As with GopDisplay, only ask kextd to
    // load IOGPUFamily when IOAcceleratorES is genuinely absent: a kext load
    // from this early context can block the boot.
    {
        const OSSymbol *preferred = OSSymbol::withCString(candidates[0]);
        const OSMetaClass *preferredMeta =
            preferred ? OSMetaClass::getMetaClassWithName(preferred) : nullptr;
        if (preferred) preferred->release();
        if (!preferredMeta) {
            kern_return_t loaded = OSKextLoadKextWithIdentifier("com.apple.iokit.IOGPUFamily");
            note("E5METALREG IOGPUFamily load=%x", loaded);
        }
    }

    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        const char *candidate = candidates[i];
        const OSSymbol *name = OSSymbol::withCString(candidate);
        const OSMetaClass *candidateMeta =
            name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
        if (name) name->release();
        if (!candidateMeta) continue;
        const uint32_t candidateSize = candidateMeta->getClassSize();
        if (candidateSize != sizeof(IOService)) {
            note("E5METALREG SKIP base=%s size=%u expected=%u", candidate,
                 candidateSize, (unsigned)sizeof(IOService));
            continue;
        }
        parent = candidateMeta;
        baseName = candidate;
        break;
    }
    if (!parent) {
        note("E5METALREG FAIL accelerator base IOAcceleratorES/IOAccelerator");
        return;
    }

    // Preserve Apple's accelerator class name if present.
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
    accelerator->registerService();
    note("E5METALREG PASS base=%s class=%s plugin=NativeE5Metal entry=NativeE5MetalDevice",
         baseName, nameForABI);
}
} // namespace E5MetalDiscovery
