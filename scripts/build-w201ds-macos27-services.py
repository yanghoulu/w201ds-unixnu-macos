#!/usr/bin/env python3
"""Build TB710FU macOS 27 OS services archive (AppleKeyStoreState + board hooks).

Follows the pinned schema2 device archive pattern (build-tb710fu-source-storage):
verifies the pinned UniXNU gitlink for drivers/AppleKeyStoreState, compiles with
the macOS 27 ABI (arm64e-apple-ios27.0 + TARGET_OS_OSX=1), defers the IOKit
metaclass constructor, and invalidates the XNU link target when the archive changes.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def revision(path):
    top = Path(subprocess.check_output(
        ['git', '-C', str(path), 'rev-parse', '--show-toplevel'], text=True).strip()).resolve()
    if top != path.resolve():
        raise SystemExit(f'Initialize the pinned component before native build: {path}')
    return subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip()


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def defer_constructor(obj, late, init):
    data = bytearray(obj.read_bytes())
    if struct.unpack_from('<I', data)[0] != 0xfeedfacf:
        raise SystemExit(f'{obj}: not a 64-bit Mach-O object')
    count = struct.unpack_from('<I', data, 16)[0]
    symtab, renamed, offset = None, 0, 32
    for _ in range(count):
        command, size = struct.unpack_from('<II', data, offset)
        if command == 0x19:
            sections = struct.unpack_from('<I', data, offset + 64)[0]
            for index in range(sections):
                section = offset + 72 + index * 80
                if data[section:section + 16].rstrip(b'\0') == b'__mod_init_func':
                    data[section:section + 16] = b'__mod_deferred\0\0'
                    flags = struct.unpack_from('<I', data, section + 64)[0]
                    struct.pack_into('<I', data, section + 64, flags & ~0xff)
                    renamed += 1
        elif command == 0x2:
            symtab = struct.unpack_from('<IIII', data, offset + 8)
        offset += size
    if not renamed:
        raise SystemExit(f'{obj}: expected eager metaclass constructor section missing')
    if symtab is None:
        raise SystemExit(f'{obj}: no symbol table')
    symoff, nsyms, stroff, _ = symtab
    external = 0
    for index in range(nsyms):
        entry = symoff + index * 16
        string, n_type = struct.unpack_from('<IB', data, entry)
        name = bytes(data[stroff + string:]).split(b'\0', 1)[0]
        if name == init.encode():
            struct.pack_into('<B', data, entry + 4, n_type | 0x01)
            external += 1
    if not external:
        raise SystemExit(f'{obj}: expected deferred constructor {init} missing from symbols')
    late.write_bytes(bytes(data))


def main():
    device = Path(os.environ['UNIXNU_DEVICE']).resolve()
    tree = Path.cwd().resolve()
    catalog = tree / 'components.toml'
    if not catalog.is_symlink():
        raise SystemExit('Expected the fixed framework catalog link in the resolved tree')
    framework = catalog.resolve().parent
    aks_dir = framework / 'drivers/AppleKeyStoreState'
    aes_dir = framework / 'drivers/SoftwareAES'
    if not (aks_dir / 'NativeKeyStoreEvents.cpp').is_file():
        raise SystemExit(f'Missing AppleKeyStoreState submodule: {aks_dir}')
    if not (aes_dir / 'OriginalAESABI.h').is_file():
        raise SystemExit(f'Missing SoftwareAES submodule: {aes_dir}')
    expected_aks = revision(aks_dir)
    expected_aes = revision(aes_dir)

    records = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_record_path = records / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    if not cpp_record_path.is_file():
        raise SystemExit(f'Missing compile record: {cpp_record_path}')
    cpp_record = json.loads(cpp_record_path.read_text().strip().rstrip(','))

    adapter = helper('tb710fu_ufs_adapter', device / 'scripts/build-w201ds-compile-adapter.py')
    target = helper('tb710fu_source_target', framework / 'scripts/kernel_target.py')

    output = tree / 'build/w201ds-macos27-services'
    output.mkdir(parents=True, exist_ok=True)
    archive = output / 'libW201dsMacos27Services.a'
    archive.unlink(missing_ok=True)

    # Generate build-local OriginalAESABI.h & NativeAES.cpp bound dynamically to the
    # live 26C5035r IOAESAccelerator metaclass (verified 0x120 on hardware) without
    # modifying fetched source caches or emitting duplicate/undefined IOAESAccelerator symbols.
    orig_abi = (aes_dir / 'OriginalAESABI.h').read_text()
    abi_text = orig_abi.replace(
        'class IOCryptoAccelerator : public IOService {',
        'class __attribute__((visibility("hidden"))) IOCryptoAccelerator : public IOService {',
        1,
    ).replace(
        'class IOAESAccelerator : public IOCryptoAccelerator {',
        'class __attribute__((visibility("hidden"))) IOAESAccelerator : public IOCryptoAccelerator {',
        1,
    ).replace(
        'OSDeclareDefaultStructors(IOCryptoAccelerator)',
        'protected:\n  IOCryptoAccelerator(const OSMetaClass *meta) : IOService(meta) {}\n  ~IOCryptoAccelerator() override = default;',
        1,
    ).replace(
        'OSDeclareDefaultStructors(IOAESAccelerator)',
        'protected:\n  IOAESAccelerator(const OSMetaClass *meta) : IOCryptoAccelerator(meta) { memset(originalFields, 0, sizeof(originalFields)); }\n  ~IOAESAccelerator() override = default;',
        1,
    )
    for decl in (
        'bool start(IOService *) override;',
        'IOWorkLoop *getWorkLoop() const override;',
        'IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) override;',
        'virtual const char *getAlgorithmName();',
        'const char *getAlgorithmName() override;',
        'virtual IOReturn performAES(void *, void *, task_t, unsigned long long, IOAESIV *,\n                             IOAESOperation, IOAESKeyData *, IOAESCompletion, void *);',
        'virtual IOReturn performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long,\n                             IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long,\n                             unsigned long long, IOAESCompletion, void *);',
        'virtual bool isKeySupported(unsigned);',
        'virtual unsigned getSupportedOptions();',
        'virtual IOReturn performAESQuantum(IOAESAcceleratorCommand *);',
        'virtual void completeAESQuantum(IOAESAcceleratorCommand *);',
        'virtual IOReturn performImmediateAES(IOAESAcceleratorCommand *);',
        'virtual void disableHardwareKey(unsigned);',
        'virtual void createSpecialKeys();',
        'virtual IOReturn _queueLocked(IOAESAcceleratorCommand *);',
        'virtual void _startCommand();',
        'virtual void _completeAES(IOAESAcceleratorCommand *);',
    ):
        if decl not in abi_text:
            raise SystemExit(f'OriginalAESABI.h changed; missing: {decl}')
        abi_text = abi_text.replace(decl, decl[:-1] + ' = 0;')
    (output / 'OriginalAESABI.h').write_text(abi_text)

    orig_aes = (aes_dir / 'NativeAES.cpp').read_text()
    anchor_methods = '  IOReturn performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long,\n                     IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long,\n                     unsigned long long, IOAESCompletion, void *) override;'
    if orig_aes.count(anchor_methods) != 1:
        raise SystemExit('NativeAES.cpp class declaration changed')
    hw_overrides = anchor_methods + '''
  IOReturn performAESQuantum(IOAESAcceleratorCommand *) override { return kIOReturnUnsupported; }
  void completeAESQuantum(IOAESAcceleratorCommand *) override {}
  IOReturn performImmediateAES(IOAESAcceleratorCommand *) override { return kIOReturnUnsupported; }
  void disableHardwareKey(unsigned) override {}
  void createSpecialKeys() override {}
  IOReturn _queueLocked(IOAESAcceleratorCommand *) override { return kIOReturnUnsupported; }
  void _startCommand() override {}
  void _completeAES(IOAESAcceleratorCommand *) override {}'''
    macro_aes = 'OSDefineMetaClassAndStructors(NativeAES, IOAESAccelerator)'
    if orig_aes.count(macro_aes) != 1:
        raise SystemExit('NativeAES.cpp metaclass macro changed')
    aes_binding = '''extern "C" const OSMetaClass *native_tb710fu_aes_parent(void);
NativeAES::MetaClass NativeAES::gMetaClass;
const OSMetaClass * const NativeAES::metaClass = &NativeAES::gMetaClass;
const OSMetaClass * const NativeAES::superClass = &IOService::gMetaClass;
NativeAES::NativeAES(const OSMetaClass *meta) : IOAESAccelerator(meta) {}
NativeAES::~NativeAES() {}
const OSMetaClass *NativeAES::getMetaClass() const { return &gMetaClass; }
NativeAES::MetaClass::MetaClass()
    : OSMetaClass("NativeAES", native_tb710fu_aes_parent(), sizeof(NativeAES)) {}
OSDefineBasicStructors(NativeAES, IOAESAccelerator)
OSDefineOperatorMethods(NativeAES)
extern "C" IOService *native_aes_allocate(void) { return OSTypeAlloc(NativeAES); }'''
    aes_text = orig_aes.replace(anchor_methods, hw_overrides, 1).replace(macro_aes, aes_binding, 1)

    # Backport UniXNU/SoftwareAES@e060206f: per-device 0x899 wrapping key for FairPlayIOKit
    # (/private/var/db/adi & /private/var/db/fpsd), RAII key scrubbing, and unsupported selector tracking.
    aes_counters_old = (
        'volatile uint32_t native_aes_unsupported_key = 0;\n'
        'volatile uint32_t native_aes_nonce_key_uses = 0;'
    )
    aes_counters_new = (
        'volatile uint32_t native_aes_unsupported_key = 0;\n'
        'volatile uint32_t native_aes_last_unsupported_selector = 0;\n'
        'volatile uint32_t native_aes_nonce_key_uses = 0;\n'
        'volatile uint32_t native_aes_fairplay_key_uses = 0;'
    )
    aes_keyfn_old = (
        'enum : uint32_t { kNonceEntangleSelector = 0x8a4 };\n'
        'static bool nonceEntangleKey(IOAESKeyData *out)\n'
        '{\n'
        '  uint64_t chip = 0;\n'
        '  if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {\n'
        '    OSData *id = OSDynamicCast(OSData, chosen->getProperty("unique-chip-id"));\n'
        '    if (id && id->getLength() >= sizeof(chip)) memcpy(&chip, id->getBytesNoCopy(), sizeof(chip));\n'
        '    chosen->release();\n'
        '  }\n'
        '  if (!chip) return false;\n'
        '  static const char label[] = "UniXNU software AES key 0x8a4";\n'
        '  unsigned char digest[SHA256_DIGEST_LENGTH];\n'
        '  SHA256_CTX context;\n'
        '  SHA256_Init(&context);\n'
        '  SHA256_Update(&context, label, sizeof(label));\n'
        '  SHA256_Update(&context, &chip, sizeof(chip));\n'
        '  SHA256_Final(digest, &context);\n'
        '  memset(out, 0, sizeof(*out));\n'
        '  out->bits = 128;\n'
        '  memcpy(out->bytes, digest, 16);\n'
        '  cc_clear(sizeof(digest), digest);\n'
        '  return true;\n'
        '}'
    )
    aes_keyfn_new = (
        'enum : uint32_t { kFairPlayLocalKeySelector = 0x899, kNonceEntangleSelector = 0x8a4 };\n'
        'static const char kFairPlayKeyLabel[] = "UniXNU software AES key 0x899";\n'
        'static const char kNonceKeyLabel[] = "UniXNU software AES key 0x8a4";\n'
        'static bool readUniqueChipId(uint64_t *chipOut)\n'
        '{\n'
        '  uint64_t chip = 0;\n'
        '  if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {\n'
        '    OSData *id = OSDynamicCast(OSData, chosen->getProperty("unique-chip-id"));\n'
        '    if (id && id->getLength() >= sizeof(chip)) memcpy(&chip, id->getBytesNoCopy(), sizeof(chip));\n'
        '    chosen->release();\n'
        '  }\n'
        '  if (!chip) return false;\n'
        '  if (chipOut) *chipOut = chip;\n'
        '  return true;\n'
        '}\n'
        'static bool derivedDeviceKey(const char *label, size_t labelBytes, IOAESKeyData *out)\n'
        '{\n'
        '  uint64_t chip = 0;\n'
        '  if (!readUniqueChipId(&chip)) return false;\n'
        '  unsigned char digest[SHA256_DIGEST_LENGTH];\n'
        '  SHA256_CTX context;\n'
        '  SHA256_Init(&context);\n'
        '  SHA256_Update(&context, label, labelBytes);\n'
        '  SHA256_Update(&context, &chip, sizeof(chip));\n'
        '  SHA256_Final(digest, &context);\n'
        '  memset(out, 0, sizeof(*out));\n'
        '  out->bits = 128;\n'
        '  memcpy(out->bytes, digest, 16);\n'
        '  cc_clear(sizeof(digest), digest);\n'
        '  cc_clear(sizeof(context), &context);\n'
        '  cc_clear(sizeof(chip), &chip);\n'
        '  return true;\n'
        '}'
    )
    aes_sup_old = '  bool isKeySupported(unsigned selector) override { return selector == 0 || selector == kNonceEntangleSelector; }'
    aes_sup_new = (
        '  bool isKeySupported(unsigned selector) override {\n'
        '    if (selector == 0) return true;\n'
        '    if (selector == kFairPlayLocalKeySelector || selector == kNonceEntangleSelector)\n'
        '      return readUniqueChipId(nullptr);\n'
        '    return false;\n'
        '  }'
    )
    aes_perform_old = (
        '  IOAESKeyData derived = {};\n'
        '  if (key->selector == kNonceEntangleSelector && key->bits == 128 && nonceEntangleKey(&derived)) {\n'
        '    __atomic_fetch_add(&native_aes_nonce_key_uses, 1, __ATOMIC_RELAXED);\n'
        '    key = &derived;\n'
        '  }\n'
        '  if (key->selector || (operation != IOAESEncrypt && operation != IOAESDecrypt)) {\n'
        '    __atomic_fetch_add(&native_aes_unsupported_key, 1, __ATOMIC_RELAXED);\n'
        '    return kIOReturnUnsupported;\n'
        '  }'
    )
    aes_perform_new = (
        '  IOAESKeyData derived = {};\n'
        '  struct DerivedKeyScrubber {\n'
        '    IOAESKeyData *data;\n'
        '    ~DerivedKeyScrubber() { cc_clear(sizeof(*data), data); }\n'
        '  } derivedScrubber{&derived};\n'
        '  if (key->selector == kNonceEntangleSelector && key->bits == 128 &&\n'
        '      derivedDeviceKey(kNonceKeyLabel, sizeof(kNonceKeyLabel), &derived)) {\n'
        '    __atomic_fetch_add(&native_aes_nonce_key_uses, 1, __ATOMIC_RELAXED);\n'
        '    key = &derived;\n'
        '  } else if (key->selector == kFairPlayLocalKeySelector && key->bits == 128 &&\n'
        '             derivedDeviceKey(kFairPlayKeyLabel, sizeof(kFairPlayKeyLabel), &derived)) {\n'
        '    __atomic_fetch_add(&native_aes_fairplay_key_uses, 1, __ATOMIC_RELAXED);\n'
        '    key = &derived;\n'
        '  }\n'
        '  if (key->selector || (operation != IOAESEncrypt && operation != IOAESDecrypt)) {\n'
        '    if (key->selector) __atomic_store_n(&native_aes_last_unsupported_selector, key->selector, __ATOMIC_RELAXED);\n'
        '    __atomic_fetch_add(&native_aes_unsupported_key, 1, __ATOMIC_RELAXED);\n'
        '    return kIOReturnUnsupported;\n'
        '  }'
    )
    if 'kFairPlayLocalKeySelector' not in aes_text:
        for label, old, new in (
            ('counters', aes_counters_old, aes_counters_new),
            ('keyfn', aes_keyfn_old, aes_keyfn_new),
            ('isKeySupported', aes_sup_old, aes_sup_new),
            ('performAES', aes_perform_old, aes_perform_new),
        ):
            if aes_text.count(old) != 1:
                raise SystemExit(f'NativeAES.cpp {label} anchor changed')
            aes_text = aes_text.replace(old, new, 1)
    gen_aes = output / 'NativeAES.cpp'
    gen_aes.write_text(aes_text)

    # Generate Tb710fuEthernetSlots.h from the verified 26C5035r IONetworkingFamily ABI fixture.
    eth_fixture = device / 'scripts/net-ether-26C5035r.json'
    if not eth_fixture.is_file():
        raise SystemExit(f'Missing Ethernet ABI fixture: {eth_fixture}')
    eth_abi = json.loads(eth_fixture.read_text())
    eth_slots = eth_abi['slots']
    eth_bindings = eth_abi['bindings']
    eth_divs = ', '.join(f'{int(d, 16):#06x}' for _, d in eth_slots)
    (output / 'Tb710fuEthernetSlots.h').write_text(
        '#pragma once\n'
        '#include <stdint.h>\n'
        f'#define TB710FU_ETH_METACLASS_VA {int(eth_bindings["__ZN20IOEthernetController10gMetaClassE"], 16):#x}ULL\n'
        f'#define TB710FU_ETH_VTABLE_VA {int(eth_abi["vtable"], 16):#x}ULL\n'
        f'#define TB710FU_ETH_C2_VA {int(eth_bindings["__ZN20IOEthernetControllerC2EPK11OSMetaClass"], 16):#x}ULL\n'
        f'#define TB710FU_ETH_INSTANCE_SIZE {int(eth_abi["instance_size"], 16):#x}U\n'
        f'#define TB710FU_ETH_SLOT_COUNT {len(eth_slots)}U\n'
        f'static const uint16_t tb710fu_eth_slot_diversity[{len(eth_slots)}] = {{ {eth_divs} }};\n'
    )

    # Patch NativeKeyStoreEvents.cpp at build time (never editing the pinned submodule)
    # with macOS 26C5035r AKS selector completion and per-user keybag handling (ported
    # from UniXNU-caihong PadKeyStoreDeviceState.inc & PadKeyStoreConfiguration.inc).
    orig_aks = (aks_dir / 'NativeKeyStoreEvents.cpp').read_text()
    aks_noop_anchor = 'case 0: case 4: case 5: case 9: case 12: case 13: case 26: case 27: case 55: case 101: case 102: case kSelCacheFlow:'
    aks_state_anchor = '        case kSelExtendedDeviceState: {\n            if (args->scalarInputCount > 1 || args->scalarOutputCount != 0) { rc = kIOReturnBadArgument; break; }\n'
    aks_default_anchor = '        default: break;\n        }\n        native_aks_call(selector, (int32_t)rc);'
    for label, anchor in (('noop', aks_noop_anchor), ('device_state', aks_state_anchor), ('default', aks_default_anchor)):
        if orig_aks.count(anchor) != 1:
            raise SystemExit(f'NativeKeyStoreEvents.cpp {label} anchor changed')
    patched_aks = orig_aks.replace(
        aks_noop_anchor,
        'case 0: case 4: case 5: case 8: case 9: case 12: case 13: case 26: case 27: case 32: case 55: case 100: case 101: case kSelCacheFlow:',
        1,
    ).replace(
        aks_state_anchor,
        '        case kSelExtendedDeviceState: {\n'
        '            if (args->scalarInputCount > 1 || args->scalarOutputCount != 0) { rc = kIOReturnBadArgument; break; }\n'
        '            if (args->scalarInputCount == 1 && args->scalarInput) {\n'
        '                const int32_t handle = static_cast<int32_t>(args->scalarInput[0]);\n'
        '                if (handle != 0 && handle != -2 && handle != -3) {\n'
        '                    rc = kIOReturnNotFound;\n'
        '                    break;\n'
        '                }\n'
        '            }\n',
        1,
    ).replace(
        aks_default_anchor,
        '        case 31: {\n'
        '            if (args->scalarInputCount != 1 || !args->scalarInput || args->scalarOutputCount != 0 ||\n'
        '                args->structureInputSize != 0 || args->structureInputDescriptor) {\n'
        '                rc = kIOReturnBadArgument;\n'
        '                break;\n'
        '            }\n'
        '            /* DER SET { SEQUENCE { UTF8String "gp", INTEGER 0 } }\n'
        '             * MobileKeyBag maps wire key "gp" to kMKBConfigGracePeriod ("GracePeriod");\n'
        '             * an empty SET causes LockScreen.appex fetchDeviceGracePeriod() to trap. */\n'
        '            static constexpr uint8_t defaultCfg[] = {\n'
        '                0x31, 0x09,\n'
        '                0x30, 0x07,\n'
        '                0x0c, 0x02, \'g\', \'p\',\n'
        '                0x02, 0x01, 0x00,\n'
        '            };\n'
        '            rc = writeOutput(args, defaultCfg, sizeof(defaultCfg));\n'
        '            break;\n'
        '        }\n'
        '        case 102:\n'
        '            __atomic_store_n(&sNotifyStateArmed, 1u, __ATOMIC_RELEASE);\n'
        '            args->scalarOutputCount = 0;\n'
        '            rc = kIOReturnSuccess;\n'
        '            break;\n'
        '        case 103:\n'
        '            if (args->scalarOutputCount < 1 || !args->scalarOutput) { rc = kIOReturnBadArgument; break; }\n'
        '            args->scalarOutput[0] = __atomic_load_n(&sNotifyStateArmed, __ATOMIC_ACQUIRE);\n'
        '            args->scalarOutputCount = 1;\n'
        '            rc = kIOReturnSuccess;\n'
        '            break;\n'
        '        case 107:\n'
        '            if (args->scalarInputCount != 0 || args->scalarOutputCount != 1 || !args->scalarOutput) { rc = kIOReturnBadArgument; break; }\n'
        '            args->scalarOutput[0] = 0;\n'
        '            rc = kIOReturnSuccess;\n'
        '            break;\n'
        '        default: break;\n'
        '        }\n'
        '        native_aks_call(selector, (int32_t)rc);',
        1,
    )
    # Wire the out-of-line structure output descriptor around the copy.
    #
    # IOUserClient::is_io_connect_method() builds this descriptor with
    #   IOMemoryDescriptor::withAddressRange(ool_output, *ool_output_size, kIODirectionIn, current_task())
    # so it is a kIOMemoryTypeVirtual descriptor over the *calling task's* memory and carries
    # kIOMemoryAsReference. Only kernel_task descriptors get kIOMemoryAutoPrepare
    # (IOGeneralMemoryDescriptor::initWithRanges); a user task's descriptor therefore arrives with
    # _wireCount == 0. IOMemoryDescriptor::writeBytes() resolves segments through
    # getPhysicalSegment(kIOMemoryMapperNone), which reaches
    # IOGeneralMemoryDescriptor::dmaCommandOperation() and panics there with
    # "IOGMD: not wired for the IODMACommand". The header contract for writeBytes is explicit that
    # the descriptor must already be prepared, so prepare/complete it here and honour both results.
    aks_writeout_anchor = (
        '    if (args->structureOutputDescriptor) {\n'
        '        if (n > args->structureOutputDescriptor->getLength()) return kIOReturnNoSpace;\n'
        '        args->structureOutputDescriptor->writeBytes(0, data, n);\n'
        '        args->structureOutputDescriptorSize = (uint32_t)n;\n'
        '        return kIOReturnSuccess;\n'
        '    }\n'
    )
    if patched_aks.count(aks_writeout_anchor) != 1:
        raise SystemExit('NativeKeyStoreEvents.cpp writeOutput anchor changed')
    patched_aks = patched_aks.replace(
        aks_writeout_anchor,
        '    if (args->structureOutputDescriptor) {\n'
        '        if (n > args->structureOutputDescriptor->getLength()) return kIOReturnNoSpace;\n'
        '        IOReturn wireResult = args->structureOutputDescriptor->prepare(kIODirectionIn);\n'
        '        if (wireResult != kIOReturnSuccess) return wireResult;\n'
        '        IOByteCount wrote = args->structureOutputDescriptor->writeBytes(0, data, n);\n'
        '        args->structureOutputDescriptor->complete(kIODirectionIn);\n'
        '        if (wrote != n) return kIOReturnNoSpace;\n'
        '        args->structureOutputDescriptorSize = (uint32_t)n;\n'
        '        return kIOReturnSuccess;\n'
        '    }\n',
        1,
    )

    aks_cls_anchor = 'class AppleKeyStoreUserClient final : public IOUserClient {'
    if patched_aks.count(aks_cls_anchor) != 1:
        raise SystemExit('NativeKeyStoreEvents.cpp class anchor changed')
    patched_aks = patched_aks.replace(
        aks_cls_anchor,
        'static uint32_t sNotifyStateArmed = 0;\n' + aks_cls_anchor,
        1,
    )
    gen_aks = output / 'NativeKeyStoreEvents.cpp'
    gen_aks.write_text(patched_aks)

    includes = [output, device / 'package', aks_dir, aes_dir, tree / '.cache/xnu-work/osfmk', tree / '.cache/xnu-work/libkern']
    sources = [
        (gen_aks, []),
        (gen_aes, ['-DNATIVE_AES_DARWIN26=1']),
        (device / 'package/AppleKeyStoreHooks.cpp', []),
        (device / 'package/Tb710fuEthernet.cpp', []),
        (device / 'package/W201dsBattery.cpp', []),
        (device / 'package/W201dsUsb.cpp', []),
        (device / 'package/W201dsTouch.cpp', []),
        (device / 'package/W201dsMali.cpp', []),
        (device / 'package/MaliGpu/E5MaliG1.cpp', []),
        (device / 'package/MaliGpu/W201dsMaliGpuAdapters.cpp', []),
        (device / 'package/Macos27Services.cpp', []),
    ]
    objects = []
    for path, extra_flags in sources:
        obj = output / (path.stem + '.o')
        command = adapter.compile_command(cpp_record, path, obj, includes, extra_flags)
        command = ['--target=arm64e-apple-ios27.0' if v.startswith('--target=') else v for v in command]
        result = subprocess.run(command, cwd=cpp_record['directory'], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (output / (path.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(f'{path.name}:\n{result.stdout[-6000:]}')
        target.check_object(obj.read_bytes(), path.name)
        if path.name in ('NativeKeyStoreEvents.cpp', 'NativeAES.cpp'):
            init = '__GLOBAL__sub_I_' + path.name
            late = obj.with_suffix('.late.o')
            defer_constructor(obj, late, init)
            target.check_object(late.read_bytes(), path.name + ' deferred')
            if path.name == 'NativeAES.cpp':
                undef = subprocess.check_output(['xcrun', 'nm', '-u', str(late)], text=True)
                bad = [line for line in undef.splitlines()
                       if 'IOAESAccelerator' in line or 'IOCryptoAccelerator' in line]
                if bad:
                    raise SystemExit('Unexpected undefined IOAESAccelerator symbols:\n' + '\n'.join(bad))
            obj = late
        objects.append(obj)

    c_record_path = records / 'bsd/DEVELOPMENT/bsd_init.o.json'
    if not c_record_path.is_file():
        c_record_path = next(records.glob('bsd/DEVELOPMENT/*.o.json'))
    c_record = json.loads(c_record_path.read_text().strip().rstrip(','))
    bwp_src = device / 'package/BootWatchdogPolicy.c'
    bwp_obj = output / 'BootWatchdogPolicy.o'
    bwp_cmd = adapter.compile_command(c_record, bwp_src, bwp_obj, [output, tree / '.cache/xnu-work/bsd', tree / '.cache/xnu-work/osfmk'], [])
    bwp_cmd = ['--target=arm64e-apple-ios27.0' if v.startswith('--target=') else v for v in bwp_cmd]
    bwp_res = subprocess.run(bwp_cmd, cwd=c_record['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (output / 'BootWatchdogPolicy.log').write_text(bwp_res.stdout)
    if bwp_res.returncode:
        raise SystemExit(f'BootWatchdogPolicy.c:\n{bwp_res.stdout[-6000:]}')
    target.check_object(bwp_obj.read_bytes(), 'BootWatchdogPolicy.c')
    objects.append(bwp_obj)

    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objects)], check=True)
    digest = sha(archive)
    (output / 'build-report.json').write_text(json.dumps({
        'archive': str(archive),
        'archive_sha256': digest,
        'aks_revision': expected_aks,
        'aes_revision': expected_aes,
        'objects_sha256': {o.name: sha(o) for o in objects},
    }, indent=2) + '\n')

    # Invalidate final XNU link target when archive changes
    link_target = records / 'mach.development.bcm2837.unstripped.noctf'
    stamp = records / '.w201ds-macos27-services-link-input.json'
    stamp_text = json.dumps({'archive_sha256': digest}, indent=2) + '\n'
    prev = stamp.read_text() if stamp.is_file() else ''
    if prev != stamp_text:
        link_target.unlink(missing_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', dir=records, prefix=stamp.name + '.', delete=False) as tf:
            tmp = Path(tf.name)
            tf.write(stamp_text)
        os.replace(tmp, stamp)
        print(f'TB710FU macOS 27 services archive changed: invalidated {link_target}')
    print(f'TB710FU macOS 27 services archive passed: {archive} ({digest[:12]})')


if __name__ == '__main__':
    main()
