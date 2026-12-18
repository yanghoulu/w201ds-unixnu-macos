#!/usr/bin/env python3
"""Build the TB710FU macOS 27 GopFramebuffer display archive (pl21).

The macOS 27 (26C5035r) `IOMobileFramebufferLegacy` is a prelinked kext class, so
this board cannot bind it the way the iPadOS recipe does (fixed collection
addresses plus a slide): XnuPrelink re-lays Apple kext text in this fileset, and
none of the 483 vtable targets in the reviewed fixture sit at their fixture
address in our own `kernel.macho` (verified by scripts/check-gop-display-abi.py).
What is stable is the *shape*: 483 authenticated vtable slots, 272 of them
IOService's, their diversities, the 0x23a0 instance extent and the field offsets.

So the generated subclass owns all 211 legacy slots (25 real overrides, 186 guards),
declares every one of them under a name whose pointer-authentication discriminator
is the original slot's diversity, and at boot adopts the live original vtable entry
for every slot the backend does not own. No original code address, symbol or vtable
is referenced at build time; package/GopDisplayStart.cpp resolves the live metaclass
by name and derives the live vtable from it.

Boot-arg `tb710fu-gop=1` gates all of it: without it
`native_tb710fu_gop_display_start` returns before touching the registry, so
tb710fu-live-log keeps its console and nothing else changes.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

FIXTURE = 'legacy-display-26C5035r.json'
DISPLAY_SOURCE = 'NativeLegacyDisplay.cpp'

# Four macOS-gated family slots (setNotifyTagMaskGated 318, supportedFrameInfo 320,
# factoryPortal 361, executeFactoryConfigurations 362) are rebound by XnuPrelink to a
# single native function, so their live entry carries that function's discriminator.
REBOUND_SLOTS = (318, 320, 361, 362)
# Base-slot methods this backend overrides. They are located in the compiled
# NativeLegacyDisplay vtable (a missing one fails the audit below) and exported
# as TB710FU_GOP_SLOT_<NAME>, because the runtime overlay must install them too:
# with only the 25 legacy methods copied, the live family entries stayed at
# these slots and nothing ever reached NativeLegacyDisplay::start().
IOSERVICE_SLOTS = ('start', 'stop', 'free', 'setPowerState', 'newUserClient', 'registerService')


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


def object_layout(data):
    """Sections and symbols of an arm64e relocatable object."""
    magic, _cpu, _subtype, kind, count = struct.unpack_from('<5I', data)
    if magic != 0xfeedfacf or kind != 1:
        raise SystemExit('not a relocatable 64-bit Mach-O object')
    sections, symbols, offset = [], [], 32
    for _ in range(count):
        command, size = struct.unpack_from('<II', data, offset)
        if command == 0x19:
            segment = data[offset + 8:offset + 24].rstrip(b'\0').decode()
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            for index in range(nsects):
                section = offset + 72 + index * 80
                name = data[section:section + 16].rstrip(b'\0').decode()
                sva, vsize, fileoff = struct.unpack_from('<QQI', data, section + 32)
                reloff, nreloc = struct.unpack_from('<2I', data, section + 56)
                sections.append({'segment': segment, 'name': name, 'va': sva, 'size': vsize,
                                 'fileoff': fileoff, 'reloff': reloff, 'nreloc': nreloc})
        elif command == 0x2:
            symoff, nsyms, stroff, _ = struct.unpack_from('<4I', data, offset + 8)
            for index in range(nsyms):
                entry = symoff + index * 16
                string, ntype, nsect, _desc, value = struct.unpack_from('<IBBHQ', data, entry)
                name = data[stroff + string:data.index(b'\0', stroff + string)].decode()
                symbols.append({'name': name, 'type': ntype, 'section': nsect, 'value': value})
        offset += size
    return sections, symbols


def object_vtable(data, sections, symbols, vtable_symbol, count):
    """[(target symbol, discriminator)] of the first count entries of the named vtable."""
    va = next(symbol['value'] for symbol in symbols if symbol['name'] == vtable_symbol)
    section = next(s for s in sections if s['va'] <= va < s['va'] + s['size'])
    entries = {}
    for index in range(section['nreloc']):
        offset, bits = struct.unpack_from('<2I', data, section['reloff'] + index * 8)
        if bits >> 28 == 11 and (bits >> 25) & 3 == 3 and (bits >> 27) & 1:
            word = struct.unpack_from('<Q', data, section['fileoff'] + offset)[0]
            entries[section['va'] + offset] = (symbols[bits & 0xffffff]['name'], (word >> 32) & 0xffff)
    return [entries.get(va + 16 + i * 8) for i in range(count)]


def demangled_label(symbol, class_name='NativeLegacyDisplay'):
    """Method label of `_ZN18NativeLegacyDisplay...` or None for another symbol."""
    marker = f'{len(class_name)}{class_name}'
    if symbol.startswith(f'__ZNK{marker}'):
        rest = symbol[len('__ZNK') + len(marker):]
    elif symbol.startswith(f'__ZN{marker}'):
        rest = symbol[len('__ZN') + len(marker):]
    else:
        return None
    digits = ''
    for character in rest:
        if not character.isdigit():
            break
        digits += character
    if not digits:
        return None
    length = int(digits)
    return rest[len(digits):len(digits) + length]


def generate_traits(path, abi, owned_slots, ioservice_slots):
    offsets = (('SURFACE_DESCRIPTOR', 0x30, 8), ('SURFACE_WIDTH', 0x58, 8),
               ('SURFACE_HEIGHT', 0x60, 8), ('SURFACE_STRIDE', 0x68, 8),
               ('SURFACE_FORMAT', 0x80, 4), ('SURFACE_PLANES', 0x98, 4))
    lines = [
        '// SPDX-License-Identifier: BSD-2-Clause-Patent',
        f'// Generated from {FIXTURE} by scripts/build-tb710fu-gop-display.py. Do not edit.',
        '#pragma once',
        f'#define TB710FU_GOP_INSTANCE_SIZE 0x{int(abi["instance_size"], 16):x}u',
        f'#define TB710FU_GOP_BASE_SLOTS {abi["base_slots"]}u',
        f'#define TB710FU_GOP_SLOT_COUNT {len(abi["slots"])}u',
        f'#define TB710FU_GOP_METACLASS_VA 0x{int(abi["bindings"]["__ZN25IOMobileFramebufferLegacy10gMetaClassE"], 16):x}ull',
        f'#define TB710FU_GOP_VTABLE_VA 0x{int(abi["vtable"], 16):x}ull',
    ]
    for name, value, width in offsets:
        lines.append(f'#define TB710FU_GOP_{name} 0x{value:x}u')
        lines.append(f'#define TB710FU_GOP_{name}_WIDTH {width}u')
    for name, slot in sorted(ioservice_slots.items()):
        lines.append(f'#define TB710FU_GOP_SLOT_{name.upper()} {slot}u')
    lines.append(f'#define TB710FU_GOP_SLOT_SWAP_SUBMIT {abi["methods"]["swap_submit"]}u')
    lines += [
        f'#define TB710FU_GOP_OWNED_COUNT {len(owned_slots)}u',
        'extern "C" const unsigned tb710fu_gop_owned_slots[TB710FU_GOP_OWNED_COUNT];',
        'extern "C" const unsigned short tb710fu_gop_slot_diversity[TB710FU_GOP_SLOT_COUNT];',
        '',
    ]
    path.write_text('\n'.join(lines))

    source = [
        '// SPDX-License-Identifier: BSD-2-Clause-Patent',
        f'// Generated from {FIXTURE} by scripts/build-tb710fu-gop-display.py. Do not edit.',
        '#include "GopDisplayTraits.h"',
        f'extern "C" const unsigned tb710fu_gop_owned_slots[{len(owned_slots)}] = {{',
        '    ' + ', '.join(str(slot) for slot in owned_slots),
        '};',
        f'extern "C" const unsigned short tb710fu_gop_slot_diversity[{len(abi["slots"])}] = {{',
    ]
    values = [int(diversity, 16) for _, diversity in abi['slots']]
    for start in range(0, len(values), 16):
        source.append('    ' + ', '.join(f'0x{value:04x}' for value in values[start:start + 16]) + ',')
    source += ['};', '']
    (path.parent / 'GopDisplayTraits.cpp').write_text('\n'.join(source))


def generate_abi_header(path, abi):
    display, request, notify = abi['display'], abi['request'], abi['notify']
    by_slot = {slot: name for name, slot in abi['methods'].items()}
    prototypes = abi['prototypes']
    first, count = abi['base_slots'], len(abi['slots'])
    leaf_slots = [slot for slot in range(first, count) if slot not in by_slot]
    if len(by_slot) + len(leaf_slots) != count - first:
        raise SystemExit('Fixture does not classify every legacy slot')
    renames = []
    for base in abi['names']:
        if base in abi['methods']:
            renames.append((abi['methods'][base], base))
        else:
            renames.append((int(base[len('opaque'):]), base))
    renames.sort()
    header = f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
// Opaque ABI storage for the original macOS 27 (26C5035r) IOMobileFramebufferLegacy,
// generated from {FIXTURE}. Every original slot is declared under a name whose
// pointer-authentication discriminator is the original slot's diversity, and every
// slot is pure here: the owned subclass answers all {count - first} legacy slots itself, so no
// original vtable entry or method symbol can be inherited or linked by accident.
#pragma once
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
struct OriginalLegacySwapRequest;
struct IOMFBSwapRec;
struct OriginalLegacyStateRequest {{uint32_t skipRequested,requested,skipPowered,powered;uint8_t changed;uint8_t pad[11];}};
static constexpr unsigned kLegacyVsyncClients={display['vsync_clients']};
static constexpr unsigned kRequestRect0={request['rect0']},kRequestRect1={request['rect1']},kRequestMasks={request['masks']},kRequestOptions={request['options']},kRequestDims={request['dims']},kRequestSurfaces={request['surfaces']},kRequestNext={request['next']};
static constexpr unsigned kLegacyCurrentSwap={display['current']};
static constexpr unsigned kSwapBrightnessFlag={request['brightness_flag']},kSwapBrightnessNits={request['brightness_nits']};
static constexpr unsigned kRequestDropReasons={request.get('drop_reasons', 0)},kRequestSwapInfoA={request.get('swap_info_a', 0)},kRequestSwapInfoB={request.get('swap_info_b', 0)};
static constexpr unsigned kLegacySwapInfoTime={display.get('swap_info_time', 0)},kLegacySwapInfoHeld={display.get('swap_info_held', 0)};
static constexpr unsigned kNotifyAsyncReference={notify.get('async_reference', 0)},kNotifyMask={notify.get('mask', 0)},kNotifyLastTime={notify.get('last_time', 0)};
static constexpr unsigned kLegacyDefaultSurface={display['default_surface']};
#define NATIVE_LEGACY_MACOS 1
#define NATIVE_LEGACY_DYNAMIC_BINDING 1
#define NATIVE_LEGACY_CANCEL_SWAPS 1
#define NATIVE_LEGACY_DEFAULT_SURFACE 0
#define NATIVE_LEGACY_LEAVES(LEAF) {' '.join(f'LEAF({slot})' for slot in leaf_slots)}
extern "C" void native_tb710fu_gop_adopt(void *);
extern "C" void tb710fu_gop_blank_now(void);
extern "C" void native_legacy_blank_power(bool off);
extern "C" IOReturn native_legacy_parent_swap_submit(void *,IOMFBSwapRec *,IOUserClient *,uint32_t *);
extern "C" bool native_legacy_publish_brightness(IOService *);
extern "C" void tb710fu_backlight_submit_native(uint64_t);
extern "C" void native_legacy_parent_free(void *);
extern "C" bool native_legacy_parent_start(void *,IOService *);
extern "C" void native_legacy_parent_stop(void *,IOService *);
extern "C" IOReturn native_legacy_parent_set_power_state(void *,unsigned long,IOService *);
extern "C" IOReturn native_legacy_parent_new_user_client(void *,task_t,void *,UInt32,IOUserClient **);
extern "C" bool native_legacy_parent_refresh_attributes(void *,uint64_t *,bool);
extern "C" void native_legacy_parent_complete_current_swap(void *);
extern "C" void native_legacy_parent_display_dimensions(void *,uint32_t *,uint32_t *);
extern "C" int native_legacy_parent_apply_state_request(void *,OriginalLegacyStateRequest *,bool);
extern "C" void native_legacy_parent_create_default_surface(void *);
extern "C" void native_legacy_api_power_observed(uint32_t,uint32_t,int);
extern "C" void native_legacy_power_transition(bool);
extern "C" IOReturn native_legacy_relbufinfo_notify_dispatch(void *,uint32_t,uint64_t,uint64_t);
extern "C" bool native_legacy_pages_uncached(const uint64_t *,unsigned);
extern "C" void native_legacy_clean_direct_descriptor(class IOMemoryDescriptor *,uint64_t,uint64_t);
struct NativeAdrenoSurfaceFenceInfo {{uint32_t global_submitted,global_retired,ring_done[2],surf_target[2],recovery_epoch,detail_state,flags;}};
extern "C" bool native_adreno_surface_fence(uint64_t,uint64_t,uint64_t,NativeAdrenoSurfaceFenceInfo *) __attribute__((weak_import));
extern "C" void native_adreno_register_display_wake(void (*)(void *),void *) __attribute__((weak_import));
extern "C" void native_adreno_arm_display_watch(uint32_t,uint32_t,uint32_t,bool) __attribute__((weak_import));
extern "C" void native_adreno_disarm_display_watch(void) __attribute__((weak_import));
extern "C" void native_adreno_display_fence_wait(void) __attribute__((weak_import));
'''
    for slot, base in renames:
        header += f'#define {base} {abi["names"][base][0]}\n'
    header += f'''class IOMobileFramebufferLegacy : public IOService {{
protected:
 IOMobileFramebufferLegacy(const OSMetaClass *meta) : IOService(meta) {{}}
 ~IOMobileFramebufferLegacy() override = default;
public:
 unsigned char originalPrivate[{int(abi['instance_size'], 16)}-sizeof(IOService)];
 void installBootDimensions(uint32_t width,uint32_t height) {{
  memcpy(reinterpret_cast<unsigned char *>(this)+{display['width']},&width,4);memcpy(reinterpret_cast<unsigned char *>(this)+{display['height']},&height,4);
 }}
 const OriginalLegacySwapRequest *pendingSwapRequest() const {{
  const OriginalLegacySwapRequest *request=nullptr;
  memcpy(&request,reinterpret_cast<const unsigned char *>(this)+{display['head']},sizeof(request));return request;
 }}
 const OriginalLegacySwapRequest *queuedAfter(const OriginalLegacySwapRequest *request) const {{
  if(!request)return nullptr;
  const OriginalLegacySwapRequest *next=nullptr;
  memcpy(&next,reinterpret_cast<const unsigned char *>(request)+kRequestNext,sizeof(next));return next;
 }}
 // Tail queue: head {display['head']}, tail pointer {display['tail']}, each request's next {request['next']} and previous link {request['prev']};
 // the head moves to the current-swap slot {display['current']} for the original completion body.
 bool activateOnlyPendingSwap(const OriginalLegacySwapRequest *request) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  auto bytes=reinterpret_cast<const unsigned char *>(request);
  const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;
  memcpy(&current,self+{display['current']},8);memcpy(&head,self+{display['head']},8);memcpy(&tail,self+{display['tail']},8);
  if(!request || current || head!=request)return false;
  memcpy(&next,bytes+{request['next']},8);memcpy(&previous,bytes+{request['prev']},8);
  if(previous!=self+{display['head']})return false;
  if(next) {{
   const void *link=self+{display['head']};
   memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+{request['prev']},&link,8);
  }} else if(tail!=bytes+{request['next']})return false;
  memcpy(self+{display['current']},&request,8);
  if(next) {{memcpy(self+{display['head']},&next,8);}}
  else {{const void *empty=nullptr,*emptyTail=self+{display['head']};memcpy(self+{display['head']},&empty,8);memcpy(self+{display['tail']},&emptyTail,8);}}
  return true;
 }}
'''
    for slot in range(first, count):
        if slot in by_slot:
            prototype = prototypes[by_slot[slot]].replace('=0', '').strip()
            header += f' virtual {prototype}=0;\n'
        else:
            header += f' virtual __attribute__((noreturn)) void opaque{slot}()=0;\n'
    header += f'}};\nstatic_assert(sizeof(IOMobileFramebufferLegacy)=={int(abi["instance_size"], 16)},"Actual original instance extent");\n'
    path.write_text(header)


def transform_display(source):
    text = source.read_text()
    request_include = '#include "NativeLegacyRequest.h"\n'
    if text.count(request_include) != 1:
        raise SystemExit('NativeLegacyDisplay.cpp request include changed')
    text = text.replace(request_include,
                        request_include + '#include "GopDisplayLayout.h"\n#include "GopDisplayTiming.h"\n', 1)
    macro = 'OSDefineMetaClassAndStructors(NativeLegacyDisplay,IOMobileFramebufferLegacy)'
    if text.count(macro) != 1:
        raise SystemExit('NativeLegacyDisplay.cpp metaclass macro changed')
    binding = '''// pl21: bind to the live macOS 27 IOMobileFramebufferLegacy metaclass that
// package/GopDisplayStart.cpp resolves by name; no original symbol, address or
// vtable is linked into this object.
NativeLegacyDisplay::MetaClass NativeLegacyDisplay::gMetaClass;
const OSMetaClass * const NativeLegacyDisplay::metaClass = &NativeLegacyDisplay::gMetaClass;
const OSMetaClass * const NativeLegacyDisplay::superClass = &IOService::gMetaClass;
NativeLegacyDisplay::NativeLegacyDisplay(const OSMetaClass *meta) : IOMobileFramebufferLegacy(meta) {}
NativeLegacyDisplay::~NativeLegacyDisplay() {}
const OSMetaClass *NativeLegacyDisplay::getMetaClass() const { return &gMetaClass; }
extern "C" const OSMetaClass *native_tb710fu_legacy_parent(void);
NativeLegacyDisplay::MetaClass::MetaClass()
    : OSMetaClass("NativeLegacyDisplay", native_tb710fu_legacy_parent(), sizeof(NativeLegacyDisplay)) {}
OSDefineBasicStructors(NativeLegacyDisplay, IOMobileFramebufferLegacy)
OSDefineOperatorMethods(NativeLegacyDisplay)'''
    text = text.replace(macro, binding, 1)

    allocate = 'IOService *native_legacy_display_allocate(void) {return new NativeLegacyDisplay;}'
    if text.count(allocate) != 1:
        raise SystemExit('NativeLegacyDisplay.cpp allocation entry changed')
    text = text.replace(
        allocate,
        'IOService *native_legacy_display_allocate(void) {NativeLegacyDisplay *display=new NativeLegacyDisplay;'
        'if(display)native_tb710fu_gop_adopt(display);return display;}', 1)

    # Qualified base calls are the only place the source names the original class;
    # route each to the live adopted slot instead of an unresolvable symbol.
    for pattern, replacement in (
            ('IOMobileFramebufferLegacy::free();', 'native_legacy_parent_free(this);'),
            ('IOMobileFramebufferLegacy::stop(provider);', 'native_legacy_parent_stop(this,provider);'),
            ('IOMobileFramebufferLegacy::start(provider)', 'native_legacy_parent_start(this,provider)'),
            ('IOMobileFramebufferLegacy::setPowerState(ordinal,device)',
             'native_legacy_parent_set_power_state(this,ordinal,device)'),
            ('IOMobileFramebufferLegacy::getRefreshAttributes(words,fixed)',
             'native_legacy_parent_refresh_attributes(this,words,fixed)'),
            ('IOMobileFramebufferLegacy::completeCurrentSwap();',
             'native_legacy_parent_complete_current_swap(this);'),
            ('IOMobileFramebufferLegacy::newUserClient(task,security,type,client)',
             'native_legacy_parent_new_user_client(this,task,security,type,client)')):
        if pattern not in text:
            raise SystemExit(f'NativeLegacyDisplay.cpp lost the original call: {pattern}')
        text = text.replace(pattern, replacement)

    anchor = '#define LEAF(n)'
    if text.count(anchor) != 1:
        raise SystemExit('NativeLegacyDisplay.cpp leaf anchor changed')
    forwarders = ('    // pl21: base bodies this backend does not implement dispatch through the adopted live vtable.\n'
                  '    void getDisplayDimensions(uint32_t *width,uint32_t *height) override {native_legacy_parent_display_dimensions(this,width,height);}\n'
                  '    void completeCurrentSwap() override {native_legacy_parent_complete_current_swap(this);}\n'
                  '    int applyStateRequest(OriginalLegacyStateRequest *request,bool powered) override {\n'
                  '        const int rc=native_legacy_parent_apply_state_request(this,request,powered);\n'
                  '        if(request)native_legacy_api_power_observed(request->skipPowered,request->powered,rc);\n'
                  '        if(rc==0 && request && !request->skipPowered)native_legacy_power_transition(request->powered!=0);\n'
                  '        return rc;\n'
                  '    }\n'
                  '    void create_default_fb_surface() override {native_legacy_parent_create_default_surface(this);}\n')
    text = text.replace(anchor, forwarders + anchor, 1)

    # macOS 27.3 WindowServer puts optional luminance in the swap record.
    # UniXNU-xiaomipad8pro@223b22cc documents the two packed fields.
    # Decode only the snapshot here. The backlight worker owns I2C.
    register = '        IOService::registerService(options);native_legacy_registration_observed(this);'
    if text.count(register) != 1:
        raise SystemExit('NativeLegacyDisplay brightness registration anchor changed')
    text = text.replace(register,
        '        if(primary)nativeBrightness=native_legacy_publish_brightness(this);\n' + register)
    text = text.replace(anchor, """    bool nativeBrightness=false;
    IOReturn swap_submit(IOMFBSwapRec *record,IOUserClient *client,uint32_t *result) override {
        uint64_t nits=0;
        if(nativeBrightness && record) {
            auto bytes=reinterpret_cast<const uint8_t *>(record);
            if(bytes[kSwapBrightnessFlag]&1)memcpy(&nits,bytes+kSwapBrightnessNits,sizeof(nits));
        }
        IOReturn status=native_legacy_parent_swap_submit(this,record,client,result);
        if(status==kIOReturnSuccess && nits)tb710fu_backlight_submit_native(nits);
        return status;
    }
""" + anchor, 1)

    # pl43: IOMobileFramebufferLegacy::start() only runs IOService::start(); the
    # platform subclass that normally supplies the panel is the sole caller of
    # startHardware(). Nothing called it here, so bootMapping and primary stayed
    # unset and the offline PM gate rejected every start. Call it explicitly, and
    # make every silent early exit of the backend visible on the CDC log.
    patches = (
        # pl45: pl44 proved the crash is inside this function - the log stops
        # after native_tb710fu_gop_display_start() announced "start" and shows no
        # byte from startDisplay() itself. Each of the four sub-steps now
        # announces itself, so the next hardware run names the exact step
        # instead of ending at the caller. IOLog is used because this generated
        # translation unit already calls it (IOKit/IOLib.h); it reaches COM5
        # through the same kprintf -> _cnputc -> CDC tap path as the existing
        # GopDisplay lines.
        ('    bool startDisplay(IOService *provider) {\n'
         '        if(!native_legacy_parent_start(this,provider))return false;\n',
         '    bool startDisplay(IOService *provider) {\n'
         '        IOLog("TB710FU GopDisplay: startDisplay 1/4 before base start\\n");\n'
         '        if(!native_legacy_parent_start(this,provider)){IOLog("TB710FU GopDisplay: startDisplay 1/4 base start failed\\n");IOLog("TB710FU GopDisplay: base start failed\\n");return false;}\n'
         '        IOLog("TB710FU GopDisplay: startDisplay 2/4 after base start\\n");\n'
         '        // No caller in this port reached startHardware(): the platform subclass that\n'
         '        // owns the panel does that in Apple\'s stack and is absent here. Without it\n'
         '        // bootMapping and primary stay unset and the gate below rejects the start.\n'
         '        // Guard on bootMapping: now that NativeLegacyDisplay owns the start slot,\n'
         '        // the base start runs our overrides, and a second call here would map the\n'
         '        // same range twice and reset a display the base had already brought up.\n'
         '        IOLog("TB710FU GopDisplay: startDisplay 3/4 before startHardware\\n");\n'
         '        if(!bootMapping && !startHardware()){IOLog("TB710FU GopDisplay: startHardware failed\\n");return false;}\n'
         '        IOLog("TB710FU GopDisplay: startDisplay 4/4 after startHardware\\n");\n'
         '        IOLog("TB710FU GopDisplay: startHardware ok boot=%p primary=%u\\n",(void*)bootMapping,primary?1u:0u);\n'),
        ('        PE_Video video={};IOService *provider=getProvider();\n'
         '        if(!provider || PE_current_console(&video) || !video.v_baseAddr ||\n'
         '           !video.v_width || !video.v_height || video.v_depth!=32 || video.v_rotate ||\n'
         '           video.v_width>16384 || video.v_height>16384 || video.v_rowBytes<video.v_width*4 ||\n'
         '           video.v_rowBytes>UINT64_MAX/video.v_height)return false;\n'
         '        IOMemoryMap *mapping=provider->mapDeviceMemoryWithIndex(0,kIOMapInhibitCache);\n'
         '        if(!mapping)return false;\n',
         '        PE_Video video={};IOService *provider=getProvider();\n'
         '        if(!provider){IOLog("TB710FU GopDisplay: startHardware without provider\\n");return false;}\n'
         '        const int consoleErr=PE_current_console(&video);\n'
         '        if(consoleErr || !video.v_baseAddr || !video.v_width || !video.v_height ||\n'
         '           video.v_depth!=32 || video.v_rotate || video.v_width>16384 || video.v_height>16384 ||\n'
         '           video.v_rowBytes<video.v_width*4 || video.v_rowBytes>UINT64_MAX/video.v_height) {\n'
         '            IOLog("TB710FU GopDisplay: startHardware no usable console err=%d phys=%llx %ux%u depth=%u stride=%u rotate=%u\\n",\n'
         '                consoleErr,(unsigned long long)video.v_baseAddr,(unsigned)video.v_width,(unsigned)video.v_height,\n'
         '                (unsigned)video.v_depth,(unsigned)video.v_rowBytes,(unsigned)video.v_rotate);\n'
         '            return false;\n'
         '        }\n'
         '        IOMemoryMap *mapping=provider->mapDeviceMemoryWithIndex(0,kIOMapWriteCombineCache);\n'
         '        if(!mapping) {\n'
         '            IOLog("TB710FU GopDisplay: startHardware %s has no device memory at index 0\\n",\n'
         '                provider->getMetaClass()?provider->getMetaClass()->getClassName():"?");\n'
         '            return false;\n'
         '        }\n'),
        ('                OSSafeReleaseNULL(bootMapping);bootMapping=mapping;mapping=nullptr;primary=video.v_display==1;\n',
         '                IOLog("TB710FU GopDisplay: framebuffer mapped %ux%u stride=%u phys=%llx primary=%u\\n",\n'
         '                    width,height,(unsigned)video.v_rowBytes,(unsigned long long)mapping->getPhysicalAddress(),video.v_display==1?1u:0u);\n'
         '                OSSafeReleaseNULL(bootMapping);bootMapping=mapping;mapping=nullptr;primary=video.v_display==1;\n'),
        ('        if(enabled!=1 || phase!=4 || !provider || !bootMapping || !primary) {\n'
         '            native_legacy_pm_observed(1,kIOReturnNotReady,0);native_legacy_parent_stop(this,provider);return false;\n',
         '        if(enabled!=1 || phase!=4 || !provider || !bootMapping || !primary) {\n'
         '            IOLog("TB710FU GopDisplay: pm gate enabled=%u phase=%u provider=%p boot=%p primary=%u\\n",\n'
         '                enabled,phase,(void*)provider,(void*)bootMapping,primary?1u:0u);\n'
         '            native_legacy_pm_observed(1,kIOReturnNotReady,0);native_legacy_parent_stop(this,provider);return false;\n'),
        ('        PE_parse_boot_argn("offline-legacy-gop",&enabled,sizeof(enabled));\n'
         '        if(enabled!=1)return false;\n',
         '        PE_parse_boot_argn("offline-legacy-gop",&enabled,sizeof(enabled));\n'
         '        if(enabled!=1){IOLog("TB710FU GopDisplay: startHardware offline-legacy-gop=%u\\n",enabled);return false;}\n'),
        ('        bool valid=mapping->getVirtualAddress() && mapping->getPhysicalAddress()==video.v_baseAddr &&\n'
         '                   mapping->getLength()==video.v_rowBytes*video.v_height;\n',
         '        const IOPhysicalAddress mappedPhys=mapping->getPhysicalAddress();\n'
         '        const IOByteCount mappedBytes=mapping->getLength();\n'
         '        bool valid=mapping->getVirtualAddress() && mappedPhys==video.v_baseAddr &&\n'
         '                   mappedBytes==video.v_rowBytes*video.v_height;\n'
         '        if(!valid)IOLog("TB710FU GopDisplay: mapping does not match console va=%p phys=%llx/%llx bytes=%llu/%llu\\n",\n'
         '            (void*)mapping->getVirtualAddress(),(unsigned long long)mappedPhys,(unsigned long long)video.v_baseAddr,\n'
         '            (unsigned long long)mappedBytes,(unsigned long long)((uint64_t)video.v_rowBytes*video.v_height));\n'),
        ('            valid=width==video.v_width && height==video.v_height;\n',
         '            valid=width==video.v_width && height==video.v_height;\n'
         '            if(!valid)IOLog("TB710FU GopDisplay: dimensions %ux%u do not match console %ux%u\\n",\n'
         '                (unsigned)width,(unsigned)height,(unsigned)video.v_width,(unsigned)video.v_height);\n'),
        # pl52: the six macOS IOMFB client entry points are the only way WindowServer gets
        # a mode onto this display. Each one now records its first call and answer, so a
        # pl53 boot names the exact call that was refused instead of only "no frames".
        ('extern "C" void native_legacy_frame_colors_observed(const uint32_t *colors,const uint64_t *counts,uint64_t other);\n',
         'extern "C" void native_legacy_frame_colors_observed(const uint32_t *colors,const uint64_t *counts,uint64_t other);\n'
         '// 1 setDigitalOutMode, 2 setDisplayDevice, 3 setGammaTable, 4 setColorRemapMode,\n'
         '// 5 getColorRemapMode, 6 swapSetColorMatrix; first call of each is logged once.\n'
         'extern "C" void native_legacy_mode_observed(unsigned,uint32_t,uint32_t,IOReturn);\n'),
        # pl52: IODisplay is OSDefineMetaClassAndAbstractStructors in 26C5035r
        # (__ZNK9IODisplay9MetaClass5allocEv = movz x0,#0; ret), so pl51's
        # allocClassWithName("IODisplay") could only answer null and the worker always
        # logged "not attached". IODisplayConnect is the concrete IOGraphics nub whose
        # metaclass alloc constructs a real instance; it derives from IODisplay, and no
        # Mac can allocate the bare base class either, so CoreDisplay must accept the
        # subclass. Each step is reported so a failure names itself.
        ('        OSObject *object=(loaded==kOSReturnSuccess || loaded==kOSKextReturnStartStopError)?OSMetaClass::allocClassWithName("IODisplay"):nullptr;\n'
         '        IOService *display=OSDynamicCast(IOService,object);\n'
         '        OSData *edid=OSDynamicCast(OSData,self->getProperty("NativeDisplayEDID"));\n'
         '        bool attached=false;\n'
         '        if(display && edid && display->init()) {\n',
         '        OSObject *object=(loaded==kOSReturnSuccess || loaded==kOSKextReturnStartStopError)?OSMetaClass::allocClassWithName("IODisplay"):nullptr;\n'
         '        const bool abstractBase=(object==nullptr);\n'
         '        if(!object && (loaded==kOSReturnSuccess || loaded==kOSKextReturnStartStopError))object=OSMetaClass::allocClassWithName("IODisplayConnect");\n'
         '        IOService *display=OSDynamicCast(IOService,object);\n'
         '        OSData *edid=OSDynamicCast(OSData,self->getProperty("NativeDisplayEDID"));\n'
         '        bool attached=false;bool inited=false;\n'
         '        if(display && edid && (inited=display->init())) {\n'),
        ('        IOLog("NativeLegacyDisplay: display object %s (kext %d)\\n",attached?"attached":"not attached",(int)loaded);\n',
         '        IOLog("NativeLegacyDisplay: display object %s (kext %d object %p display %p class %s abstract %d init %d attach %d edid %d)\\n",\n'
         '            attached?"attached":"not attached",(int)loaded,(void *)object,(void *)display,\n'
         '            display && display->getMetaClass()?display->getMetaClass()->getClassName():"none",\n'
         '            (int)abstractBase,(int)inited,(int)attached,(int)(edid!=nullptr));\n'),
        ('        IOReturn status=native_legacy_parent_set_power_state(this,ordinal,device);\n'
         '        native_legacy_pm_observed(4,status,ordinal);return status;\n',
         '        IOReturn status=native_legacy_parent_set_power_state(this,ordinal,device);\n'
         '        if(status==kIOReturnSuccess)native_legacy_power_transition(ordinal!=0);\n'
         '        native_legacy_pm_observed(4,status,ordinal);return status;\n'),
        ('    IOReturn setDigitalOutMode(uint32_t colorID,uint32_t timingID) override {\n'
         '        if(colorID!=kDisplayColorID || timingID!=kDisplayTimingID)return kIOReturnBadArgument;\n'
         '        uint32_t width=0,height=0;getDisplayDimensions(&width,&height);\n'
         '        setProperty("DisplayWidth",width,32);setProperty("DisplayHeight",height,32);setProperty("DPTimingModeId",timingID,32);\n'
         '        return kIOReturnSuccess;\n'
         '    }\n',
         '    IOReturn setDigitalOutMode(uint32_t colorID,uint32_t timingID) override {\n'
         '        const unsigned scanHz=native_legacy_scanout_hz();\n'
         '        const unsigned curHz=scanHz?scanHz:native_legacy_vblank_hz();\n'
         '        const bool validTiming=(timingID==kDisplayTimingID) || (timingID==kDisplayTimingID+1u) || (timingID==kDisplayTimingID+2u);\n'
         '        if(colorID!=kDisplayColorID || !validTiming){native_legacy_mode_observed(1,colorID,timingID,kIOReturnBadArgument);return kIOReturnBadArgument;}\n'
         '        if(timingID==kDisplayTimingID+2u) {\n'
         '            if(curHz!=144u && tb710fu_panel_switch_hz(144u)!=0){native_legacy_mode_observed(1,colorID,timingID,kIOReturnError);return kIOReturnError;}\n'
         '            tbTargetHz=144u;\n'
         '        } else if(timingID==kDisplayTimingID+1u) {\n'
         '            if(curHz!=60u && tb710fu_panel_switch_hz(60u)!=0){native_legacy_mode_observed(1,colorID,timingID,kIOReturnError);return kIOReturnError;}\n'
         '            tbTargetHz=60u;\n'
         '        } else {\n'
         '            const unsigned targetHz=tbBaseHz?tbBaseHz:((scanHz>=100u)?120u:scanHz);\n'
         '            if(curHz!=targetHz && tb710fu_panel_switch_hz(targetHz)!=0){native_legacy_mode_observed(1,colorID,timingID,kIOReturnError);return kIOReturnError;}\n'
         '            tbTargetHz=targetHz;\n'
         '        }\n'
         '        tbVsyncDiv=0;\n'
         '        uint32_t width=0,height=0;getDisplayDimensions(&width,&height);\n'
         '        setProperty("DisplayWidth",width,32);setProperty("DisplayHeight",height,32);setProperty("DPTimingModeId",timingID,32);\n'
         '        if(primary)native_legacy_set_refresh_properties(this);\n'
         '        native_legacy_mode_observed(1,colorID,timingID,kIOReturnSuccess);\n'
         '        return kIOReturnSuccess;\n'
         '    }\n'
         '    IOReturn getDigitalModeBlock(task_t,uint32_t block,uint32_t offset,\n'
         '        const uint64_t *,uint32_t parameterCount,uint8_t *output,size_t length) const override {\n'
         '        if(block!=65)return kIOReturnUnsupported;\n'
         '        uint32_t curTiming=kDisplayTimingID;\n'
         '        if(tbTargetHz==144u)curTiming=kDisplayTimingID+2u;\n'
         '        else if(tbTargetHz==60u && tbBaseHz!=60u)curTiming=kDisplayTimingID+1u;\n'
         '        uint32_t mode[11]={0,kDisplayColorID,curTiming};\n'
         '        if(offset!=0 || parameterCount!=0 || !output || length!=sizeof(mode))return kIOReturnBadArgument;\n'
         '        if(!primary || !bootMapping)return kIOReturnNotReady;\n'
         '        memcpy(output,mode,sizeof(mode));\n'
         '        return kIOReturnSuccess;\n'
         '    }\n'),
        ('    IOReturn setDisplayDevice(uint32_t) override {return kIOReturnSuccess;}\n',
         '    IOReturn setDisplayDevice(uint32_t device) override {native_legacy_mode_observed(2,device,0,kIOReturnSuccess);return kIOReturnSuccess;}\n'),
        ('    IOReturn setGammaTable(void *) override {return kIOReturnSuccess;}\n',
         '    IOReturn setGammaTable(void *) override {native_legacy_mode_observed(3,0,0,kIOReturnSuccess);return kIOReturnSuccess;}\n'),
        ('    IOReturn setColorRemapMode(uint32_t mode) override {colorRemapMode=mode;return kIOReturnSuccess;}\n',
         '    IOReturn setColorRemapMode(uint32_t mode) override {colorRemapMode=mode;native_legacy_mode_observed(4,mode,0,kIOReturnSuccess);return kIOReturnSuccess;}\n'),
        ('    IOReturn getColorRemapMode(uint32_t *mode) override {if(!mode)return kIOReturnBadArgument;*mode=colorRemapMode;return kIOReturnSuccess;}\n',
         '    IOReturn getColorRemapMode(uint32_t *mode) override {if(!mode){native_legacy_mode_observed(5,0,0,kIOReturnBadArgument);return kIOReturnBadArgument;}*mode=colorRemapMode;native_legacy_mode_observed(5,*mode,0,kIOReturnSuccess);return kIOReturnSuccess;}\n'),
        ('    IOReturn swapSetColorMatrix(void *,uint32_t,uint32_t) override {return kIOReturnSuccess;}\n',
         '    IOReturn swapSetColorMatrix(void *,uint32_t,uint32_t) override {native_legacy_mode_observed(6,0,0,kIOReturnSuccess);return kIOReturnSuccess;}\n'),
    )
    for before, after in patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp start patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    # pl70: the display macOS actually reads is the 256-byte EDID that publishDisplayContainer()
    # publishes as NativeDisplayEDID (and attachDisplayObject() copies to the IODisplay as
    # IODisplayEDID); the 128-byte block GopDisplayStart.cpp sets on the provider is overwritten
    # before CoreDisplay looks at it. That block described a derived CVT reduced-blanking timing
    # (blanking 160 x 23) with the clock clamped to 0xffff once the boot-arg rate made it
    # overflow, and it carried no range-limits descriptor at all, so macOS had no refresh span
    # to offer and the size it reported was not the panel's.
    #
    # The panel's own Linux driver (SpendyYT/tb710fu-linux @ 4d04410,
    # panel-nt36532-wqhd-dual-dsi-dsc.c) defines the only real mode: 3200x2000 at 120 Hz with
    # htotal 3524 (front 276, sync 16, back 32) and vtotal 2260 (front 26, sync 2, back 232).
    # The base block keeps the 60 Hz variant of those totals because 120 Hz needs 955.71 MHz,
    # which the 16-bit clock field cannot hold; the high-refresh modes belong in the DisplayID
    # section, which carries a 24-bit clock in kHz.
    panel_patches = (
        ('        // Detailed timing: the derived reduced-blanking timing of publishDisplayAttributes (blanking 160 x 23, sync 32 x 6, front 48 x 3).\n'
         '        unsigned hz=60;PE_parse_boot_argn("vsync",&hz,sizeof(hz));if(!hz || hz>240)hz=60;\n'
         '        const uint32_t hBlank=160,vBlank=23,hFront=48,hSync=32,vFront=3,vSync=6;\n'
         '        uint64_t clock=(uint64_t)(width+hBlank)*(height+vBlank)*hz/10000;if(clock>0xffff)clock=0xffff;\n',
         '        // Detailed timing: the panel\'s real totals. The 120 Hz variant needs a 955.71 MHz\n'
         '        // pixel clock, which does not fit this 16-bit field, and the DPU is not driving 120 Hz\n'
         '        // yet, so the base block names the 60 Hz variant of the same totals and the boot\n'
         '        // argument is deliberately not consulted here.\n'
         '        const uint32_t hFront=276,hSync=16,hBack=32,vFront=26,vSync=2,vBack=232;\n'
         '        const uint32_t hBlank=hFront+hSync+hBack,vBlank=vFront+vSync+vBack;\n'
         '        const unsigned baseHz=60;\n'
         '        uint64_t clock=(uint64_t)(width+hBlank)*(height+vBlank)*baseHz/10000;if(clock>0xffff)clock=0xffff;\n'
         '        // tb710fu-edid-120hz=1 additionally names the panel\'s real 120 Hz mode in the\n'
         '        // DisplayID section and widens the range descriptor to cover it. It is off by\n'
         '        // default because nothing reprograms the DSI link clock or the DPU timing engine\n'
         '        // for 120 Hz, so an advertised fast mode would be one the scanout cannot switch\n'
         '        // to. v68 published 144/120 Hz the same way and was reverted (0947822) after the\n'
         '        // IOMFB client received a mode change it never completed a swap on.\n'
         '        unsigned advertise120=(native_legacy_scanout_hz()>=120u)?1u:0u;PE_parse_boot_argn("tb710fu-edid-120hz",&advertise120,sizeof(advertise120));\n'),
        ('        edid[8]=0x55;edid[9]=0xd8;            // manufacturer "UNX", as the display attributes\' ManufacturerID\n',
         '        edid[8]=0x30;edid[9]=0xae;            // manufacturer "LEN", matching TB710FU panel\n'),
        ("        static const uint8_t name[18]={0,0,0,0xfc,0,'U','n','i','X','N','U','\\n',' ',' ',' ',' ',' ',' '};\n",
         "        static const uint8_t name[18]={0,0,0,0xfc,0,'T','B','7','1','0','F','U','\\n',' ',' ',' ',' ',' '};\n"),
        ('        d[8]=(uint8_t)hFront;d[9]=(uint8_t)hSync;d[10]=(uint8_t)((vFront&0xf)<<4|(vSync&0xf));d[11]=0;\n',
         '        // Byte 11 carries the high bits: horizontal front porch 9-8 in 7-6, horizontal sync\n'
         '        // 9-8 in 5-4, vertical front porch 5-4 in 3-2, vertical sync 5-4 in 1-0. The vertical\n'
         '        // fields are only six bits wide (a four-bit low nibble above plus these two), so their\n'
         '        // high part is value >> 4; shifting them by 8 as the horizontal fields are would drop\n'
         '        // the top bit and report a front porch of 10 instead of 26.\n'
         '        d[8]=(uint8_t)hFront;d[9]=(uint8_t)hSync;d[10]=(uint8_t)(((vFront&0xf)<<4)|(vSync&0xf));\n'
         '        d[11]=(uint8_t)((((hFront>>8)&0x3)<<6)|(((hSync>>8)&0x3)<<4)|(((vFront>>4)&0x3)<<2)|((vSync>>4)&0x3));\n'),
        ('        for(unsigned at=90;at<126;at+=18)edid[at+3]=0x10;   // dummy descriptors\n',
         '        // Range limits (tag 0xfd). macOS reads the vertical span here to decide which refresh\n'
         '        // rates it may offer; the original block had no range descriptor at all, only dummy\n'
         '        // ones, so Display Settings had nothing to show but the single base timing.\n'
         '        // Layout: tag, offset flags, min/max vertical, min/max horizontal, max clock / 10 MHz,\n'
         '        // extended timing type, then padding.\n'
         '        // The span is 48-60 Hz on purpose. The DPU really does scan at 120 Hz, so the\n'
         '        // 60 Hz here is not the panel\'s rate but the rate this descriptor can carry: the\n'
         '        // max vertical field is one byte and the max horizontal one tops out at 255 kHz,\n'
         '        // while the 120 Hz variant of this timing runs 271.2 kHz. Widening the span\n'
         '        // alone changes what macOS offers without changing what the scanout produces,\n'
         '        // which is exactly what v68 did and had reverted. With tb710fu-edid-120hz=1 the\n'
         '        // span widens together with the DisplayID timing below, and the horizontal\n'
         '        // maximum is clamped to the 255 kHz the field holds.\n'
         '        edid[90]=0;edid[91]=0;edid[92]=0;edid[93]=0xfd;edid[94]=0;\n'
         '        edid[95]=48;edid[96]=advertise120==1?144:60;edid[97]=30;\n'
         '        edid[98]=advertise120==1?255:90;edid[99]=advertise120==1?120:48;\n'
         '        edid[100]=0x00;   // default GTF\n'
         '        edid[101]=0x0a;\n'
         '        for(unsigned i=102;i<108;++i)edid[i]=0x20;\n'
         '        edid[108+3]=0x10;   // one dummy descriptor closes the block\n'),
        # The timing element and the EDID must name the mode the DPU actually scans, not the rate the
        # refresh tick was asked for. vsync= paces the tick; it does not reprogram the panel. v68's
        # selector reported the boot-arg rate above an unchanged 60 Hz scanout and was reverted for
        # that. native_legacy_scanout_hz() measures the real rate from the INTF frame counters, the
        # same way breezeczz/UniXNU-caihong's padSelectRefresh() verifies its own mode switch.
        ('    bool publishDisplayAttributes(uint32_t width,uint32_t height) {\n'
         '        unsigned hz=60;PE_parse_boot_argn("vsync",&hz,sizeof(hz));if(!hz || hz>240)hz=60;\n',
         '    bool publishDisplayAttributes(uint32_t width,uint32_t height) {\n'
         '        // Measured, so this follows the panel if the scanout is ever reprogrammed.\n'
         '        unsigned scanHz=native_legacy_scanout_hz();if(!scanHz || scanHz>240)scanHz=60;\n'
         '        unsigned hz=(scanHz>=100u)?120u:scanHz;\n'
         '        tbBaseHz=(uint8_t)hz;\n'),
        ('        uint32_t hTotal=width+160,vTotal=height+23;\n',
         '        uint32_t hTotal=width+324,vTotal=height+260;\n'),
        ('        word(4,hTotal);word(8,width);word(12,32);word(16,80);word(20,48);word(28,1);\n',
         '        word(4,hTotal);word(8,width);word(12,16);word(16,32);word(20,276);word(28,1);\n'),
        ('        word(36,vTotal);word(40,height);word(44,6);word(48,14);word(52,3);word(56,hz<<16);\n',
         '        word(36,vTotal);word(40,height);word(44,2);word(48,232);word(52,26);word(56,hz<<16);\n'),
        ('        OSArray *colors=OSArray::withCapacity(1),*timings=OSArray::withCapacity(1),*timingColors=OSArray::withCapacity(1);\n',
         '        OSObject *timing60=nullptr,*timing144=nullptr;\n'
         '        if(hz>60u) {\n'
         '            uint8_t timingData60[80]={};\n'
         '            memcpy(timingData60,timingData,sizeof(timingData60));\n'
         '            const uint32_t hz60=60u<<16,clk60=(uint32_t)((uint64_t)hTotal*vTotal*60u);\n'
         '            memcpy(timingData60+56,&hz60,4);memcpy(timingData60+68,&clk60,4);\n'
         '            timing60=native_legacy_ioav_timing(timingData60,2,4);\n'
         '        }\n'
         '        if(scanHz>=100u) {\n'
         '            uint8_t timingData144[80]={};\n'
         '            memcpy(timingData144,timingData,sizeof(timingData144));\n'
         '            const uint32_t hz144=144u<<16,clk144=(uint32_t)((uint64_t)hTotal*vTotal*144u);\n'
         '            memcpy(timingData144+56,&hz144,4);memcpy(timingData144+68,&clk144,4);\n'
         '            timing144=native_legacy_ioav_timing(timingData144,2,4);\n'
         '        }\n'
         '        OSArray *colors=OSArray::withCapacity(1),*timings=OSArray::withCapacity(3),*preferredTimings=OSArray::withCapacity(1),*timingColors=OSArray::withCapacity(1);\n'),
        ('            if(!timing || !color || !attributes || !product || !chromaticity || !white || !transport || !source || !scaling ||\n'
         '               !colors || !timings || !timingColors)break;\n',
         '            if(!timing || !color || !attributes || !product || !chromaticity || !white || !transport || !source || !scaling ||\n'
         '               !colors || !timings || !preferredTimings || !timingColors)break;\n'),
        ('            if(!colors->setObject(color) || !timingColors->setObject(color) || !timings->setObject(timing))break;\n'
         '            native_legacy_ioav_timing_colors(timing,timingColors);\n'
         '            if(!putString(product,"ManufacturerID","UNX") || !putNumber(product,"ProductID",0) || !putNumber(product,"SerialNumber",0) ||\n'
         '               !putString(product,"ProductName","UniXNU Display"))break;\n',
         '            if(!colors->setObject(color) || !timingColors->setObject(color) || !timings->setObject(timing) || !preferredTimings->setObject((scanHz==144u && timing144)?timing144:timing))break;\n'
         '            native_legacy_ioav_timing_colors(timing,timingColors);\n'
         '            if(timing60) {\n'
         '                ident(timing60,kDisplayTimingID+1u);\n'
         '                const uint32_t score60=900u;\n'
         '                memcpy(reinterpret_cast<uint8_t *>(timing60)+kIOAVElementScore,&score60,4);\n'
         '                if(timings->setObject(timing60))native_legacy_ioav_timing_colors(timing60,timingColors);\n'
         '            }\n'
         '            if(timing144) {\n'
         '                ident(timing144,kDisplayTimingID+2u);\n'
         '                const uint32_t score144=(scanHz==144u)?1000u:950u;\n'
         '                memcpy(reinterpret_cast<uint8_t *>(timing144)+kIOAVElementScore,&score144,4);\n'
         '                if(timings->setObject(timing144))native_legacy_ioav_timing_colors(timing144,timingColors);\n'
         '            }\n'
         '            if(!putString(product,"ManufacturerID","LEN") || !putNumber(product,"ProductID",0x710Fu) || !putNumber(product,"SerialNumber",0) ||\n'
         '               !putString(product,"ProductName","TB710FU"))break;\n'),
        ('        OSSafeReleaseNULL(timings);OSSafeReleaseNULL(timingColors);OSSafeReleaseNULL(color);OSSafeReleaseNULL(timing);\n',
         '        OSSafeReleaseNULL(timings);OSSafeReleaseNULL(preferredTimings);OSSafeReleaseNULL(timingColors);OSSafeReleaseNULL(color);OSSafeReleaseNULL(timing);OSSafeReleaseNULL(timing60);OSSafeReleaseNULL(timing144);\n'),
        # The DisplayID section carries the container ID block, and with tb710fu-edid-120hz=1 a
        # Type VII detailed timing for the panel's real 120 Hz mode. That block is where the
        # 120 Hz pixel clock fits: it is a 24-bit count of kHz rather than the base block's
        # 16-bit count of 10 kHz units, so 955.71 MHz is representable. The timing is not marked
        # preferred, so the base 60 Hz descriptor stays the mode macOS picks by default. v68
        # wrote a Type VII timing here and was reverted because nothing had reprogrammed the
        # panel; the boot argument keeps that ordering instead of breaking it.
        ('        x[0]=0x70;x[1]=0x20;x[2]=19;x[3]=0;x[4]=0;   // DisplayID 2.0 section: 19 bytes of data blocks\n'
         '        x[5]=0x29;x[6]=0;x[7]=16;containerID(x+8);\n'
         '        unsigned sum=0;for(unsigned i=1;i<24;++i)sum+=x[i];x[24]=(uint8_t)(0x100-(sum&0xff));\n',
         '        x[0]=0x70;x[1]=0x20;x[2]=19;x[3]=0;x[4]=0;   // DisplayID 2.0 section: 19 bytes of data blocks\n'
         '        x[5]=0x29;x[6]=0;x[7]=16;containerID(x+8);\n'
         '        // Type VII detailed timing (tag 0x22, 20 bytes): a 24-bit pixel clock in kHz, a\n'
         '        // flags byte, then horizontal active, blank, front porch and sync and vertical\n'
         '        // active, blank, front porch and sync as 16-bit values minus one. The top bit of\n'
         '        // each front porch is that axis\' sync polarity: positive for v and negative for\n'
         '        // h, matching the separate-sync flags of the base descriptor.\n'
         '        if(advertise120==1) {\n'
         '            const uint64_t totalPixels=(uint64_t)(width+hBlank)*(height+vBlank);\n'
         '            unsigned aspect=8;   // undefined\n'
         '            if((uint64_t)width*10u==(uint64_t)height*16u)aspect=5;        // 16:10\n'
         '            else if((uint64_t)width*9u==(uint64_t)height*16u)aspect=4;    // 16:9\n'
         '            else if((uint64_t)width*3u==(uint64_t)height*4u)aspect=2;     // 4:3\n'
         '            else if((uint64_t)width*5u==(uint64_t)height*4u)aspect=1;     // 5:4\n'
         '            else if(width==height)aspect=0;                               // 1:1\n'
         '            const unsigned fields[8]={width-1u,hBlank-1u,hFront-1u,hSync-1u,\n'
         '                                      height-1u,vBlank-1u,(vFront-1u)|0x8000u,vSync-1u};\n'
         '            const bool boot144=(native_legacy_vblank_hz()==144u);\n'
         '            auto writeType7=[&](uint8_t *t,unsigned rate,bool preferred) {\n'
         '                const uint32_t khz=(uint32_t)((totalPixels*rate+500u)/1000u-1u);\n'
         '                t[0]=0x22;t[1]=0;t[2]=20;\n'
         '                t[3]=(uint8_t)khz;t[4]=(uint8_t)(khz>>8);t[5]=(uint8_t)(khz>>16);\n'
         '                t[6]=(uint8_t)((preferred?0x80u:0u)|aspect);\n'
         '                for(unsigned i=0;i<8;++i){t[7+i*2]=(uint8_t)fields[i];t[8+i*2]=(uint8_t)(fields[i]>>8);}\n'
         '            };\n'
         '            writeType7(x+24,120u,!boot144);\n'
         '            writeType7(x+47,144u,boot144);\n'
         '            x[2]=(uint8_t)(19+23+23);\n'
         '        }\n'
         '        unsigned sum=0;for(unsigned i=1;i<5u+x[2];++i)sum+=x[i];x[5+x[2]]=(uint8_t)(0x100-(sum&0xff));\n'),
    )
    for before, after in panel_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp panel patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    layout_patches = (
        ('extern "C" uint64_t native_legacy_surface_stride(OSObject *),native_legacy_surface_allocation(OSObject *);\n',
         'extern "C" uint64_t native_legacy_surface_stride(OSObject *),native_legacy_surface_allocation(OSObject *);\n'
         'extern "C" uint64_t native_legacy_surface_base_offset(OSObject *);\n'
         'extern "C" unsigned native_legacy_scanout_hz(void);\n'
         'extern "C" int tb710fu_panel_switch_hz(unsigned targetHz);\n'
         'extern "C" bool native_legacy_vblank_start(void);\n'
         'extern "C" void native_legacy_vblank_stop(void);\n'
         'extern "C" unsigned native_legacy_vblank_hz(void);\n'
         'extern "C" uint64_t native_legacy_vblank_edge(void);\n'
         'extern "C" bool native_legacy_vblank_active(void);\n'
         'extern "C" bool native_legacy_software_vsync(void);\n'),
        # The tick must run while the panel is raising vblanks, whether or not a client has
        # registered. The original platform subclass called the family's vsync sender directly from
        # the panel's vblank for exactly this reason: the render server needs to receive a vblank
        # before it decides it wants them, so gating the first one on a registration that only the
        # first one can trigger is a deadlock the port inherited when it lost that caller.
        ('    void armVsync() {\n'
         '        if(!vsyncTimer || vsyncArmed || !vsyncWanted())return;\n',
         '    void armVsync() {\n'
         '        // A live hardware vblank is reason enough on its own: the sender below walks its own\n'
         '        // client list, so an empty list costs nothing and the compositor gets the first one.\n'
         '        // W201DS has no usable hardware vblank (GIC attach fails), so with the rate pinned\n'
         '        // from boot args the work-loop timer itself is the software vblank source.\n'
         '        if(!vsyncTimer || vsyncArmed || (!vsyncWanted() && !native_legacy_vblank_active() &&\n'
         '            !native_legacy_software_vsync()))return;\n'),
        ('        vsyncArmed=false;\n'
         '        if(!vsyncTimer)return;\n'
         '        if(!vsyncWanted()){native_legacy_vsync_observed(2,vsyncHz);return;}\n',
         '        vsyncArmed=false;\n'
         '        if(!vsyncTimer)return;\n'
         '        // Keep ticking while the hardware raises vblanks even with no registered client, so a\n'
         '        // compositor that needs a vblank to learn it wants them is not starved of the first.\n'
         '        const bool live=native_legacy_vblank_active();\n'
         '        if(!vsyncWanted() && !live && !native_legacy_software_vsync()){\n'
         '            native_legacy_vsync_observed(2,vsyncHz);return;}\n'),
        # The vblank subscription outlives no display object: stop it with the tick that consumes it.
        # Leaving the interrupt enabled after stopVsync() would keep firing into a torn-down handler
        # for as long as the DPU scans, which is exactly the window in which the object is freed.
        ('    void stopVsync() {\n'
         '        if(!vsyncTimer)return;\n'
         '        vsyncTimer->cancelTimeout();\n'
         '        if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(vsyncTimer);\n'
         '        OSSafeReleaseNULL(vsyncTimer);vsyncArmed=false;\n'
         '    }\n',
         '    void stopVsync() {\n'
         '        // Unsubscribe first: the handler writes only through the mapped DPU window, but it must\n'
         '        // not be left enabled once the object that owns the counters is going away.\n'
         '        native_legacy_vblank_stop();\n'
         '        if(!vsyncTimer)return;\n'
         '        vsyncTimer->cancelTimeout();\n'
         '        if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(vsyncTimer);\n'
         '        OSSafeReleaseNULL(vsyncTimer);vsyncArmed=false;\n'
         '    }\n'),
        # Retain the boot rate until the multi-frame INTF measurement is available.
        ('    uint64_t vsyncInterval=0,vsyncNext=0;\n',
         '    uint64_t vsyncInterval=0,vsyncNext=0,lastVsync=0;\n'
         '    uint32_t tbTargetHz=0;\n'
         '    uint8_t tbBaseHz=0;\n'
         '    uint8_t tbVsyncDiv=0;\n'),
        ('        unsigned hz=native_legacy_refresh_hz();\n'
         '        if(hz<=60 || hz>240)return true;\n'
         '        unsigned locked=0;PE_parse_boot_argn("vsync-fixed",&locked,sizeof(locked));\n'
         '        const uint64_t interval=(1ull<<32)/hz;\n'
         '        uint64_t machTime=0;nanoseconds_to_absolutetime(interval*1000000000ull>>32,&machTime);\n'
         '        words[0]=interval;words[1]=machTime;\n'
         '        if(fixed || locked==1){words[2]=interval;words[3]=machTime;}\n'
         '        native_legacy_vsync_observed(5,hz);\n',
         '        unsigned hz=native_legacy_refresh_hz();\n'
         '        const unsigned effHz=(tbTargetHz==60u)?60u:((tbTargetHz==144u)?144u:((tbTargetHz==120u)?120u:hz));\n'
         '        if(effHz<60 || effHz>240 || (effHz==60u && tbTargetHz!=60u))return true;\n'
         '        unsigned locked=0;PE_parse_boot_argn("vsync-fixed",&locked,sizeof(locked));\n'
         '        const uint64_t interval=(1ull<<32)/effHz;\n'
         '        uint64_t machTime=0;nanoseconds_to_absolutetime(interval*1000000000ull>>32,&machTime);\n'
         '        words[0]=interval;words[1]=machTime;\n'
         '        if(fixed || locked==1){words[2]=interval;words[3]=machTime;}\n'
         '        native_legacy_vsync_observed(5,effHz);\n'),
        ('        vsyncHz=hz;vsyncTimer=timer;native_legacy_vsync_observed(4,hz);\n',
         '        vsyncHz=hz;vsyncTimer=timer;native_legacy_vsync_observed(4,hz);\n'
         '        lastVsync=0;native_legacy_vblank_start();\n'),
        ("""        const uint64_t now=mach_absolute_time();
        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);
        native_legacy_vsync_observed(1,vsyncHz);
        vsyncNext+=vsyncInterval;
        if(vsyncNext<=now){vsyncNext=now+vsyncInterval;native_legacy_vsync_observed(3,vsyncHz);}
        vsyncArmed=true;vsyncTimer->wakeAtTime(vsyncNext);
""",
         """        const unsigned measured=native_legacy_vblank_hz();
        if(measured && measured!=vsyncHz) {
            nanoseconds_to_absolutetime(1000000000ull/measured,&vsyncInterval);
            vsyncHz=measured;
        }
        const uint64_t edge=live?native_legacy_vblank_edge():0;
        const uint64_t now=mach_absolute_time(),continuous=mach_continuous_time();
        if(now>=vsyncNext && now-vsyncNext>=vsyncInterval)native_legacy_vsync_observed(3,vsyncHz);
        const uint64_t stamp=tb710fu_vsync_tick(now,edge,vsyncInterval,lastVsync,&vsyncNext);
        vsyncArmed=true;vsyncTimer->wakeAtTime(vsyncNext);
        if(stamp) {
            lastVsync=stamp;
            const bool div60=(!measured && tbTargetHz==60u && vsyncHz>=100u);
            bool deliver=true;
            if(div60){tbVsyncDiv^=1u;deliver=(tbVsyncDiv==0);}
            if(deliver) {
                const uint64_t effInterval=div60?(vsyncInterval*2u):vsyncInterval;
                native_legacy_vsync_notify(this,stamp,continuous-(now-stamp),effInterval);
                native_legacy_vsync_observed(1,div60?60u:vsyncHz);
            }
            // Retire an already latched flip on this work-loop pass. Do it
            // after notifying: completion may start another swap synchronously.
            if(latchRequest && latchTimer && mdp && tbDirectLatchReady()) {
                latchTimer->cancelTimeout();
                latchTick();
            }
        }
"""),
        ('        uint64_t sourceStride=native_legacy_surface_stride(surface);\n'
         '        uint64_t allocation=native_legacy_surface_allocation(surface);\n',
         '        uint64_t sourceStride=native_legacy_surface_stride(surface);\n'
         '        uint64_t sourceBaseOffset=native_legacy_surface_base_offset(surface);\n'
         '        uint64_t allocation=native_legacy_surface_allocation(surface);\n'),
        ('        if(!memory || !memory->metaCast("IOMemoryDescriptor") || !native_legacy_surface_bounds(width,height,sourceStride,allocation,memory->getLength()) ||\n',
         '        if(!memory || !memory->metaCast("IOMemoryDescriptor") || !native_legacy_surface_bounds(width,height,sourceStride,allocation,memory->getLength()) ||\n'
         '           !tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,memory->getLength(),nullptr,nullptr) ||\n'),
        ('                const uint64_t offset=(uint64_t)(height/2)*sourceStride+(uint64_t)(width/2)*8;\n',
         '                const uint64_t offset=(uint64_t)(height/2)*sourceStride+(uint64_t)(width/2)*8;\n'),
        ('                if(descriptor && offset+8<=descriptor->getLength() && descriptor->readBytes(offset,pixel,8)==8) {\n',
         '                if(descriptor && sourceBaseOffset<=descriptor->getLength() && offset+8<=descriptor->getLength()-sourceBaseOffset &&\n'
         '                   descriptor->readBytes(sourceBaseOffset+offset,pixel,8)==8) {\n'),
        ('        if(!gpuBypass) {\n'
         '            if(!native_legacy_prepare_scanout()) {native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;}\n'
         '        }\n'
         '        noteSurface(surface,memory);\n'
         '        const bool half=nativeHalf(native_legacy_surface_format(surface),native_legacy_surface_planes(surface));\n',
         '        const bool half=nativeHalf(native_legacy_surface_format(surface),native_legacy_surface_planes(surface));\n'
         '        const bool directScanout=directOn && !half && !gpuBypass && !latchRequest;\n'
         '        if(!gpuBypass && !directScanout && !native_legacy_prepare_scanout()) {\n'
         '            native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;\n'
         '        }\n'
         '        noteSurface(surface,memory);\n'),
        ('        if(directOn && !half && !gpuBypass && !latchRequest) {\n'
         '            if(!gpuWrote(request)) {transferred=true;return;}\n'
         '            const int slot=directSlot(surface,memory);\n',
         '        if(directScanout) {\n'
         '            // Direct DPU scanout double-buffers SSPP + CTL flush and latches at vblank;\n'
         '            // resolve the direct slot first so OPT-E1 per-surface fence waits only on\n'
         '            // GPU jobs that actually wrote this swapchain surface.\n'
         '            const int slot=directSlot(surface,memory);\n'
         '            if(!gpuWrote(request,slot>=0?&directSlots[slot]:nullptr)) {transferred=true;return;}\n'),
        ('            if(slot>=0) {\n'
         '                native_legacy_swap_stage(1);\n'
         '                flip(directSlots[slot].iova,uint32_t(sourceStride));directBoot=false;\n',
         '            uint32_t planeIova=0;\n'
         '            if(slot>=0 && tb710fu_gop_plane_iova(directSlots[slot].iova,sourceBaseOffset,memory->getLength(),&planeIova)) {\n'
         '                native_legacy_swap_stage(1);\n'
         '                flip(planeIova,uint32_t(sourceStride));directBoot=false;\n'
         '                native_legacy_blank_power(false);\n'),
        ('        IOMemoryMap *source=memory->map(kIOMapAnywhere|kIOMapReadOnly|kIOMapCopybackCache);\n'
         '        if(!source || !source->getVirtualAddress() || source->getLength()<allocation) {\n'
         '            OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnNoMemory,request,0);return;\n'
         '        }\n'
         '        flush_dcache64((addr64_t)source->getVirtualAddress(),(unsigned)source->getLength(),false);\n',
         '        IOMemoryMap *source=memory->map(kIOMapAnywhere|kIOMapReadOnly|kIOMapCopybackCache);\n'
         '        if(!source || !source->getVirtualAddress() || source->getLength()<allocation) {\n'
         '            OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnNoMemory,request,0);return;\n'
         '        }\n'
         '        uint64_t sourceOffset=0,sourceBytes=0;\n'
         '        const uintptr_t sourceAddress=(uintptr_t)source->getVirtualAddress();\n'
         '        if(!tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,source->getLength(),&sourceOffset,&sourceBytes) ||\n'
         '           sourceOffset>UINTPTR_MAX-sourceAddress) {\n'
         '            OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '        }\n'
         '        const void *sourcePixels=(const void *)(sourceAddress+sourceOffset);\n'
         '        flush_dcache64((addr64_t)source->getVirtualAddress(),(unsigned)source->getLength(),false);\n'),
        ('                reinterpret_cast<const void *>(source->getVirtualAddress()),source->getLength(),sourceStride,width,height)) {\n',
         '                sourcePixels,sourceBytes,sourceStride,width,height)) {\n'),
        ('                    bootMapping->getLength(),video.v_rowBytes,reinterpret_cast<const void *>(source->getVirtualAddress()),\n'
         '                    source->getLength(),sourceStride,width,height,shadow,shadowValid);\n',
         '                    bootMapping->getLength(),video.v_rowBytes,sourcePixels,\n'
         '                    sourceBytes,sourceStride,width,height,shadow,shadowValid);\n'),
        ('                bootMapping->getLength(),video.v_rowBytes,reinterpret_cast<const void *>(source->getVirtualAddress()),\n'
         '                source->getLength(),sourceStride,width,height)) {\n',
         '                bootMapping->getLength(),video.v_rowBytes,sourcePixels,\n'
         '                sourceBytes,sourceStride,width,height)) {\n'),
        ('        if(!source || PE_current_console(&video) || video.v_baseAddr!=bootMapping->getPhysicalAddress() || video.v_width!=width || video.v_height!=height)return;\n'
         '        uint8_t *out=reinterpret_cast<uint8_t *>(bootMapping->getVirtualAddress());\n'
         '        for(uint32_t y=0;y<height && uint64_t(y+1)*video.v_rowBytes<=bootMapping->getLength();++y)\n'
         '            if(source->readBytes(uint64_t(y)*shownStride,out+uint64_t(y)*video.v_rowBytes,uint64_t(width)*4)!=uint64_t(width)*4)return;\n',
         '        uint64_t sourceOffset=0,sourceBytes=0;\n'
         '        const uint64_t baseOffset=native_legacy_surface_base_offset(directSlots[shownSlot].surface);\n'
         '        if(!source || PE_current_console(&video) || video.v_baseAddr!=bootMapping->getPhysicalAddress() || video.v_width!=width || video.v_height!=height ||\n'
         '           !tb710fu_gop_plane_span(baseOffset,shownStride,height,source->getLength(),&sourceOffset,&sourceBytes))return;\n'
         '        uint8_t *out=reinterpret_cast<uint8_t *>(bootMapping->getVirtualAddress());\n'
         '        for(uint32_t y=0;y<height && uint64_t(y+1)*video.v_rowBytes<=bootMapping->getLength();++y)\n'
         '            if(source->readBytes(sourceOffset+uint64_t(y)*shownStride,out+uint64_t(y)*video.v_rowBytes,uint64_t(width)*4)!=uint64_t(width)*4)return;\n'),
        ('                       native_legacy_surface_bounds(width,height,native_legacy_surface_stride(surface),\n'
         '                           native_legacy_surface_allocation(surface),memory->getLength())) {\n',
         '                       native_legacy_surface_bounds(width,height,native_legacy_surface_stride(surface),\n'
         '                           native_legacy_surface_allocation(surface),memory->getLength()) &&\n'
         '                       tb710fu_gop_plane_span(native_legacy_surface_base_offset(surface),\n'
         '                           native_legacy_surface_stride(surface),height,memory->getLength(),nullptr,nullptr)) {\n'),
    )
    for before, after in layout_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp plane-layout patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    sample_patches = (
        ('extern "C" void native_legacy_copy_timing_observed(uint64_t ticks,uint64_t bytes);\n',
         'extern "C" void native_legacy_copy_timing_observed(uint64_t ticks,uint64_t bytes);\n'
         'extern "C" uint64_t native_legacy_gop_sample_begin(uint32_t *,unsigned,const void *,uint64_t,uint64_t,\n'
         '    const volatile void *,uint64_t,uint64_t,uint32_t,uint32_t);\n'
         'extern "C" void native_legacy_gop_sample_end(uint64_t,uint64_t,const uint32_t *,const void *,uint64_t,uint64_t,uint32_t,\n'
         '    const volatile void *,uint64_t,uint32_t,uint32_t);\n'
         'extern "C" bool native_legacy_gop_frame_begin(const void *,uint64_t,uint64_t,\n'
         '    const volatile void *,uint64_t,uint64_t,uint32_t,uint32_t);\n'
         'extern "C" void native_legacy_gop_frame_abort(void);\n'
         'extern "C" void native_legacy_gop_frame_end(uint64_t,uint32_t,const volatile void *,uint64_t,uint32_t,uint32_t);\n'),
        ('        uint64_t copyStart;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyStart));\n'
         '        uint64_t stored=UINT64_MAX;\n',
         '        const volatile void *scanout=reinterpret_cast<const volatile void *>(bootMapping->getVirtualAddress());\n'
         '        uint32_t sampledSource[64];\n'
         '        const uint64_t sampleFrame=native_legacy_gop_sample_begin(sampledSource,64,sourcePixels,sourceBytes,\n'
         '            sourceStride,scanout,bootMapping->getLength(),video.v_rowBytes,width,height);\n'
         '        const uint64_t sampleTime=sampleFrame?nowUs():0;\n'
         '        const bool captureFrame=native_legacy_gop_frame_begin(sourcePixels,sourceBytes,sourceStride,\n'
         '            scanout,bootMapping->getLength(),video.v_rowBytes,width,height);\n'
         '        const uint64_t captureTime=captureFrame?nowUs():0;\n'
         '        uint64_t copyStart;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyStart));\n'
         '        uint64_t stored=UINT64_MAX;\n'),
        ('                sourceBytes,sourceStride,width,height)) {\n'
         '                OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '            }\n'
         '            stored=length;\n',
         '                sourceBytes,sourceStride,width,height)) {\n'
         '                if(captureFrame)native_legacy_gop_frame_abort();\n'
         '                OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '            }\n'
         '            stored=length;\n'),
        ('native_legacy_copy_timing_observed(copyEnd-copyStart,stored);}\n'
         '        OSSafeReleaseNULL(source);transferred=true;countFormat(8);\n',
         'native_legacy_copy_timing_observed(copyEnd-copyStart,stored);}\n'
         '        if(sampleFrame)native_legacy_gop_sample_end(sampleFrame,sampleTime,sampledSource,sourcePixels,\n'
         '            sourceStride,sourceOffset,native_legacy_surface_format(surface),scanout,video.v_rowBytes,width,height);\n'
         '        if(captureFrame)native_legacy_gop_frame_end(captureTime,native_legacy_surface_format(surface),\n'
         '            scanout,video.v_rowBytes,width,height);\n'
         '        OSSafeReleaseNULL(source);transferred=true;countFormat(8);\n'),
    )
    for before, after in sample_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp pixel-observation patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    # pl126: the panel has no gamma hardware and the render server never calls
    # setGammaTable - the hardware log of a working boot shows only mode 5, 2 and
    # 6 ever asked for, so nothing between the compositor and the scanout encodes
    # a linear-light surface. A photograph of the lock screen measured 173 where
    # macOS shows 215, while full white stayed 255: the whole mid range is
    # collapsed, not the contrast. Encode sRGB in the CPU copy instead, and let
    # boot-arg fb-gamma select the variant so one kernel answers the question
    # twice: 0 or absent is the previous behaviour, 1 adds the table, 2 adds the
    # table and DefaultColorSpaceIsSRGB (which also asks the render server to
    # encode, and would double-encode if the table were on as well).
    srgb_rows = (
        (0, 13, 22, 28, 34, 38, 42, 46, 50, 53, 56, 59, 61, 64, 66, 69),
        (71, 73, 75, 77, 79, 81, 83, 85, 86, 88, 90, 92, 93, 95, 96, 98),
        (99, 101, 102, 104, 105, 106, 108, 109, 110, 112, 113, 114, 115, 117, 118, 119),
        (120, 121, 122, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136),
        (137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 148, 149, 150, 151),
        (152, 153, 154, 155, 155, 156, 157, 158, 159, 159, 160, 161, 162, 163, 163, 164),
        (165, 166, 167, 167, 168, 169, 170, 170, 171, 172, 173, 173, 174, 175, 175, 176),
        (177, 178, 178, 179, 180, 180, 181, 182, 182, 183, 184, 185, 185, 186, 187, 187),
        (188, 189, 189, 190, 190, 191, 192, 192, 193, 194, 194, 195, 196, 196, 197, 197),
        (198, 199, 199, 200, 200, 201, 202, 202, 203, 203, 204, 205, 205, 206, 206, 207),
        (208, 208, 209, 209, 210, 210, 211, 212, 212, 213, 213, 214, 214, 215, 215, 216),
        (216, 217, 218, 218, 219, 219, 220, 220, 221, 221, 222, 222, 223, 223, 224, 224),
        (225, 226, 226, 227, 227, 228, 228, 229, 229, 230, 230, 231, 231, 232, 232, 233),
        (233, 234, 234, 235, 235, 236, 236, 237, 237, 238, 238, 238, 239, 239, 240, 240),
        (241, 241, 242, 242, 243, 243, 244, 244, 245, 245, 246, 246, 246, 247, 247, 248),
        (248, 249, 249, 250, 250, 251, 251, 251, 252, 252, 253, 253, 254, 254, 255, 255),
    )
    table = ''.join('    ' + ','.join(str(v) for v in row) + ',\n' for row in srgb_rows)
    srgb_helper = (
        '// pl126: sRGB encoding in the scanout copy (boot-arg fb-gamma, see below).\n'
        '// The 256 entries are the exact sRGB transfer function, rounded: v<=0.0031308\n'
        '// is v*12.92, everything else 1.055*v^(1/2.4)-0.055. The kernel has no pow(),\n'
        '// so the table is written out instead of computed.\n'
        'static const uint8_t native_legacy_srgb_table[256]={\n' + table + '};\n'
        '// 0 or absent: off, the previous behaviour. 1: encode the copy here. 2: leave the\n'
        '// copy alone and advertise DefaultColorSpaceIsSRGB instead, so the render server\n'
        '// encodes before it hands the surface over. The two are exclusive: asking for both\n'
        '// would encode twice, which is why one boot-arg selects one of the three.\n'
        'static inline unsigned native_legacy_gamma_mode(void) {\n'
        '    static unsigned mode=0xffffffffu;\n'
        '    if(mode==0xffffffffu){unsigned v=2u;PE_parse_boot_argn("fb-gamma",&v,sizeof v);mode=v;}\n'
        '    return mode;\n'
        '}\n'
        'static inline uint32_t native_legacy_srgb_pixel(uint32_t p) {\n'
        '    return (p&0xff000000u)|((uint32_t)native_legacy_srgb_table[(p>>16)&0xff]<<16)|\n'
        '        ((uint32_t)native_legacy_srgb_table[(p>>8)&0xff]<<8)|(uint32_t)native_legacy_srgb_table[p&0xff];\n'
        '}\n'
        '// Same layout and validation as native_legacy_copy_pixels; only the colour channels\n'
        '// go through the table. Alpha is copied through untouched, as the plain path does.\n'
        'static inline int native_legacy_copy_pixels_srgb(volatile void *destination,\n'
        '    uint64_t destinationBytes, uint64_t destinationStride, const void *source,\n'
        '    uint64_t sourceBytes, uint64_t sourceStride, uint32_t width, uint32_t height) {\n'
        '    if (!native_legacy_copy_layout(destination,destinationBytes,destinationStride,\n'
        '        source,sourceBytes,sourceStride,width,height)) return 0;\n'
        '    uintptr_t dst=(uintptr_t)destination, src=(uintptr_t)source;\n'
        '    int wide=!(dst&7) && !(destinationStride&7);\n'
        '    for (uint32_t row=0;row<height;++row) {\n'
        '        volatile uint32_t *out=(volatile uint32_t *)(dst+row*destinationStride);\n'
        '        const unsigned char *in=(const unsigned char *)(src+row*sourceStride);\n'
        '        uint32_t column=0;\n'
        '        if (wide) {\n'
        '            volatile uint64_t *out64=(volatile uint64_t *)out;\n'
        '            for (;column+2<=width;column+=2) {\n'
        '                uint32_t a,b;\n'
        '                __builtin_memcpy(&a,in+(uint64_t)column*4,4);__builtin_memcpy(&b,in+(uint64_t)column*4+4,4);\n'
        '                out64[column/2]=((uint64_t)native_legacy_srgb_pixel(b)<<32)|native_legacy_srgb_pixel(a);\n'
        '            }\n'
        '        }\n'
        '        for (;column<width;++column) {\n'
        '            uint32_t value;\n'
        '            __builtin_memcpy(&value,in+(uint64_t)column*4,4);\n'
        '            out[column]=native_legacy_srgb_pixel(value);\n'
        '        }\n'
        '    }\n'
        '    return 1;\n'
        '}\n'
        '// What the swap path calls: the plain move unless fb-gamma=1 asks for encoding here.\n'
        '// Mode 2 leaves the bytes alone because the render server is asked to encode instead.\n'
        'static inline int native_legacy_copy_scanout(volatile void *destination,uint64_t destinationBytes,\n'
        '    uint64_t destinationStride,const void *source,uint64_t sourceBytes,uint64_t sourceStride,\n'
        '    uint32_t width,uint32_t height) {\n'
        '    if (native_legacy_gamma_mode()!=1) return native_legacy_copy_pixels(destination,destinationBytes,\n'
        '        destinationStride,source,sourceBytes,sourceStride,width,height);\n'
        '    return native_legacy_copy_pixels_srgb(destination,destinationBytes,destinationStride,\n'
        '        source,sourceBytes,sourceStride,width,height);\n'
        '}\n'
        'static inline int native_legacy_copy_scaled_scanout(volatile void *destination,uint64_t destinationBytes,\n'
        '    uint64_t destinationStride,const void *source,uint64_t sourceBytes,uint64_t sourceStride,\n'
        '    uint32_t dstW,uint32_t dstH,uint32_t sx,uint32_t sy,uint32_t sw,uint32_t sh) {\n'
        '    if (!destination || !source || !dstW || !dstH || !sw || !sh) return 0;\n'
        '    if ((uint64_t)dstW*4u>destinationStride || (uint64_t)dstH*destinationStride>destinationBytes) return 0;\n'
        '    if ((uint64_t)(sx+sw)*4u>sourceStride || (uint64_t)(sy+sh)*sourceStride>sourceBytes) return 0;\n'
        '    const bool encode=(native_legacy_gamma_mode()==1);\n'
        '    const uintptr_t dst=(uintptr_t)destination, src=(uintptr_t)source;\n'
        '    const uint64_t stepX=((uint64_t)sw<<16)/dstW, stepY=((uint64_t)sh<<16)/dstH;\n'
        '    for (uint32_t y=0;y<dstH;++y) {\n'
        '        uint32_t srcY=sy+(uint32_t)((y*stepY)>>16);\n'
        '        if (srcY>=sy+sh) srcY=sy+sh-1u;\n'
        '        const unsigned char *in=(const unsigned char *)(src+(uint64_t)srcY*sourceStride);\n'
        '        volatile uint32_t *out=(volatile uint32_t *)(dst+(uint64_t)y*destinationStride);\n'
        '        uint64_t accX=0;\n'
        '        for (uint32_t x=0;x<dstW;++x) {\n'
        '            uint32_t srcX=sx+(uint32_t)(accX>>16);\n'
        '            if (srcX>=sx+sw) srcX=sx+sw-1u;\n'
        '            accX+=stepX;\n'
        '            uint32_t px;\n'
        '            __builtin_memcpy(&px,in+(uint64_t)srcX*4u,4);\n'
        '            out[x]=encode?native_legacy_srgb_pixel(px):px;\n'
        '        }\n'
        '    }\n'
        '    return 1;\n'
        '}\n'
        'static inline int native_legacy_copy_dstrect_scanout(volatile void *destination,uint64_t destinationBytes,\n'
        '    uint64_t destinationStride,uint32_t dispW,uint32_t dispH,const void *source,uint64_t sourceBytes,\n'
        '    uint64_t sourceStride,const uint32_t srect[4],const uint32_t drect[4]) {\n'
        '    if (!destination || !source || !dispW || !dispH || !srect[2] || !srect[3] || !drect[2] || !drect[3]) return 0;\n'
        '    if ((uint64_t)dispW*4u>destinationStride || (uint64_t)dispH*destinationStride>destinationBytes) return 0;\n'
        '    if ((uint64_t)drect[0]+drect[2]>dispW || (uint64_t)drect[1]+drect[3]>dispH) return 0;\n'
        '    if ((uint64_t)(srect[0]+srect[2])*4u>sourceStride || (uint64_t)(srect[1]+srect[3])*sourceStride>sourceBytes) return 0;\n'
        '    const bool encode=(native_legacy_gamma_mode()==1);\n'
        '    const uintptr_t dst=(uintptr_t)destination, src=(uintptr_t)source;\n'
        '    const uint32_t dx0=drect[0], dy0=drect[1], dw=drect[2], dh=drect[3];\n'
        '    const uint32_t dx1=dx0+dw, dy1=dy0+dh;\n'
        '    const uint64_t stepX=((uint64_t)srect[2]<<16)/dw, stepY=((uint64_t)srect[3]<<16)/dh;\n'
        '    for (uint32_t y=0;y<dispH;++y) {\n'
        '        volatile uint32_t *out=(volatile uint32_t *)(dst+(uint64_t)y*destinationStride);\n'
        '        if (y<dy0 || y>=dy1) {\n'
        '            for (uint32_t x=0;x<dispW;++x) out[x]=0xff000000u;\n'
        '            continue;\n'
        '        }\n'
        '        for (uint32_t x=0;x<dx0;++x) out[x]=0xff000000u;\n'
        '        uint32_t srcY=srect[1]+(uint32_t)(((uint64_t)(y-dy0)*stepY)>>16);\n'
        '        if (srcY>=srect[1]+srect[3]) srcY=srect[1]+srect[3]-1u;\n'
        '        const unsigned char *in=(const unsigned char *)(src+(uint64_t)srcY*sourceStride);\n'
        '        uint64_t accX=0;\n'
        '        for (uint32_t x=dx0;x<dx1;++x) {\n'
        '            uint32_t srcX=srect[0]+(uint32_t)(accX>>16);\n'
        '            if (srcX>=srect[0]+srect[2]) srcX=srect[0]+srect[2]-1u;\n'
        '            accX+=stepX;\n'
        '            uint32_t px;\n'
        '            __builtin_memcpy(&px,in+(uint64_t)srcX*4u,4);\n'
        '            out[x]=encode?native_legacy_srgb_pixel(px):px;\n'
        '        }\n'
        '        for (uint32_t x=dx1;x<dispW;++x) out[x]=0xff000000u;\n'
        '    }\n'
        '    return 1;\n'
        '}\n'
        'extern "C" volatile uint32_t w201ds_display_rot_flags;\n'
        'static inline int native_legacy_copy_rotated_scanout(volatile void *destination,uint64_t destinationBytes,\n'
        '    uint64_t destinationStride,const void *source,uint64_t sourceBytes,uint64_t sourceStride,\n'
        '    uint32_t dstW,uint32_t dstH,uint32_t sx,uint32_t sy,uint32_t sw,uint32_t sh,uint32_t rotFlags) {\n'
        '    w201ds_display_rot_flags = rotFlags;\n'
        '    if (!destination || !source || !dstW || !dstH || !sw || !sh) return 0;\n'
        '    if ((uint64_t)dstW*4u>destinationStride || (uint64_t)dstH*destinationStride>destinationBytes) return 0;\n'
        '    if ((uint64_t)(sx+sw)*4u>sourceStride || (uint64_t)(sy+sh)*sourceStride>sourceBytes) return 0;\n'
        '    const bool encode=(native_legacy_gamma_mode()==1);\n'
        '    const bool transpose=(rotFlags & 4u)!=0u;\n'
        '    const bool flipH=(rotFlags & 1u)!=0u;\n'
        '    const bool flipV=(rotFlags & 2u)!=0u;\n'
        '    const uintptr_t dst=(uintptr_t)destination, src=(uintptr_t)source;\n'
        '    const uint32_t logW=transpose?sh:sw, logH=transpose?sw:sh;\n'
        '    const uint64_t stepX=((uint64_t)logW<<16)/dstW, stepY=((uint64_t)logH<<16)/dstH;\n'
        '    const uint32_t kTile=16u;\n'
        '    for (uint32_t ty=0;ty<dstH;ty+=kTile) {\n'
        '        const uint32_t tyEnd=(ty+kTile<dstH)?(ty+kTile):dstH;\n'
        '        for (uint32_t tx=0;tx<dstW;tx+=kTile) {\n'
        '            const uint32_t txEnd=(tx+kTile<dstW)?(tx+kTile):dstW;\n'
        '            for (uint32_t dy=ty;dy<tyEnd;++dy) {\n'
        '                uint32_t ly=(uint32_t)((dy*stepY)>>16);\n'
        '                if (ly>=logH) ly=logH-1u;\n'
        '                volatile uint32_t *out=(volatile uint32_t *)(dst+(uint64_t)dy*destinationStride);\n'
        '                for (uint32_t dx=tx;dx<txEnd;++dx) {\n'
        '                    uint32_t lx=(uint32_t)((dx*stepX)>>16);\n'
        '                    if (lx>=logW) lx=logW-1u;\n'
        '                    uint32_t u=transpose?ly:lx;\n'
        '                    uint32_t v=transpose?lx:ly;\n'
        '                    if (flipH) u=(sw-1u)-u;\n'
        '                    if (flipV) v=(sh-1u)-v;\n'
        '                    uint32_t px;\n'
        '                    __builtin_memcpy(&px,(const unsigned char *)(src+(uint64_t)(sy+v)*sourceStride)+(uint64_t)(sx+u)*4u,4);\n'
        '                    out[dx]=encode?native_legacy_srgb_pixel(px):px;\n'
        '                }\n'
        '            }\n'
        '        }\n'
        '    }\n'
        '    return 1;\n'
        '}\n')
    color_patches = (
        ('#include <kern/thread.h>\n#endif\n',
         '#include <kern/thread.h>\n#endif\n' + srgb_helper),
        ('!attributes->setObject("DefaultColorSpaceIsSRGB",kOSBooleanFalse) ||',
         '!attributes->setObject("DefaultColorSpaceIsSRGB",native_legacy_gamma_mode()>=2?kOSBooleanTrue:kOSBooleanFalse) ||'),
        ('edid[24]=0x02;', 'edid[24]=0x06;'),
        ('!putNumber(source,"IOMFBMaxCompressedSizeInBytes",0)',
         '!putNumber(source,"IOMFBMaxCompressedSizeInBytes",0) ||\n'
         '               !putNumber(source,"IOMFBCompressionSupport",0) ||\n'
         '               !putNumber(source,"IOMFBAsyncRGBCompressionSupport",0)'),
        ('setProperty("TimingElements",timings) && ',
         'setProperty("TimingElements",timings) && setProperty("PreferredTimingElements",preferredTimings) && '
         'setDigitalOutMode(kDisplayColorID,(scanHz==144u && timing144)?(kDisplayTimingID+2u):kDisplayTimingID)==kIOReturnSuccess && '),
        ('if(!native_legacy_copy_pixels(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),',
         'if(!native_legacy_copy_scanout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),'),
        # The differential copy stores only the bytes that differ, straight from the source:
        # with the table on it would leave the first frame encoded and every later one raw.
        ('if(diffOff<0){unsigned v=0;PE_parse_boot_argn("fb-diff",&v,sizeof v);diffOff=(v!=1);}\n',
         'if(diffOff<0){unsigned v=0;PE_parse_boot_argn("fb-diff",&v,sizeof v);diffOff=(v!=1)||native_legacy_gamma_mode()==1;}\n'),
    )
    for before, after in color_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp color patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    # startDirect() returns silently when any of its five preconditions fails, and every DPU
    # counter stays at zero in that case, so a boot log cannot tell "the DPU never armed"
    # apart from "the DPU armed and then stalled". Report which condition refused, and probe
    # the active SM8650 SSPP/CTL registers dynamically instead of hardcoding Sheng's
    # kVig={0x4000,0x6000} / kCtlFlush=0x15018 / mask=0x3 (v36 flipped only the left half of
    # the 3200x2000 dual-LM panel while the right half stayed on the UEFI splash).
    direct_patches = (
        ('    static constexpr uint32_t kVig[2]={0x4000,0x6000},kCtlFlush=0x15018,kBootIova=0xb8000000U,kBootStride=0x2fa0;\n',
         '    static constexpr uint32_t kVig[2]={0x4000,0x6000},kCtlFlush=0x15018,kBootIova=0xb8000000U,kBootStride=0x2fa0;\n'
         '    struct TbDirectPipe { uint32_t addrOff; uint32_t strideOff; uint32_t delta; uint32_t flushBit; };\n'
         '    TbDirectPipe tbDirectPipes[8]={};\n'
         '    unsigned tbDirectPipeCount=0;\n'
         '    uint32_t tbDirectFlushMask=0x3u;\n'
         '    uint32_t tbDirectCtlFlush[4]={0x15018u,0,0,0};\n'
         '    unsigned tbDirectCtlCount=1;\n'
         '    uint32_t tbDirectBootIova=kBootIova;\n'
         '    uint32_t tbDirectBootStride=kBootStride;\n'
         '    uint32_t tbFlipFrame[2]={0,0};\n'
         '    bool tbFlipHaveFrames=false;\n'
         '    bool tbSlotUncached[kDirectSlots];\n'
         '    struct TbVigSaved { uint32_t off,srcSize,srcXy,outSize,outXy,opMode,qseedOp; };\n'
         '    TbVigSaved tbVigSaved[4]={};\n'
         '    unsigned tbVigSavedCount=0;\n'
         '    bool tbScaledActive=false;\n'
         '    void tbProbeDirectPipes() {\n'
         '        PE_Video video={};\n'
         '        uint32_t bootBase=kBootIova, bootEnd=kBootIova+0x2b00000u, bootStride=kBootStride;\n'
         '        if(PE_current_console(&video)==0 && video.v_baseAddr && video.v_baseAddr<0x100000000ull) {\n'
         '            bootBase=uint32_t(video.v_baseAddr);\n'
         '            bootStride=uint32_t(video.v_rowBytes);\n'
         '            uint64_t span=uint64_t(video.v_height)*uint64_t(video.v_rowBytes);\n'
         '            if(span<0x2b00000ull) span=0x2b00000ull;\n'
         '            bootEnd=bootBase+uint32_t(span);\n'
         '        }\n'
         '        tbDirectBootIova=bootBase; tbDirectBootStride=bootStride;\n'
         '        struct SsppInfo { uint32_t off; uint32_t bit; const char *name; };\n'
         '        static constexpr SsppInfo kSspps[]={\n'
         '            {0x4000u,1u<<0,"VIG0"},{0x6000u,1u<<1,"VIG1"},\n'
         '            {0x8000u,1u<<2,"VIG2"},{0xa000u,1u<<18,"VIG3"},\n'
         '            {0x24000u,1u<<11,"DMA0"},{0x26000u,1u<<12,"DMA1"},\n'
         '            {0x28000u,1u<<24,"DMA2"},{0x2a000u,1u<<25,"DMA3"},\n'
         '            {0x2c000u,1u<<13,"DMA4"},{0x2e000u,1u<<14,"DMA5"},\n'
         '        };\n'
         '        tbDirectPipeCount=0; tbDirectFlushMask=0; tbVigSavedCount=0; tbScaledActive=false;\n'
         '        for(const auto &s : kSspps) {\n'
         '            const uint32_t a0=mdp[(s.off+0x14u)/4u], st0=mdp[(s.off+0x24u)/4u]&0xffffu;\n'
         '            if(a0>=bootBase && a0<bootEnd && tbDirectPipeCount<8) {\n'
         '                tbDirectPipes[tbDirectPipeCount++]={s.off+0x14u,s.off+0x24u,a0-bootBase,s.bit};\n'
         '                tbDirectFlushMask|=s.bit;\n'
         '                if(s.off<=0xa000u && tbVigSavedCount<4) {\n'
         '                    TbVigSaved &v=tbVigSaved[tbVigSavedCount++];\n'
         '                    v={s.off,mdp[(s.off+0x00u)/4u],mdp[(s.off+0x08u)/4u],mdp[(s.off+0x0cu)/4u],\n'
         '                       mdp[(s.off+0x10u)/4u],mdp[(s.off+0x38u)/4u],mdp[(s.off+0xa04u)/4u]};\n'
         '                }\n'
         '                printf("TB710FU GopDisplay: direct pipe %s rec0 off=%x addr=%08x delta=%x stride=%u bit=%08x\\n",\n'
         '                       s.name,s.off,a0,a0-bootBase,st0,s.bit);\n'
         '            }\n'
         '            const uint32_t a1=mdp[(s.off+0x1cu)/4u], st1=mdp[(s.off+0x28u)/4u]&0xffffu;\n'
         '            const uint32_t mr=mdp[(s.off+0x170u)/4u];\n'
         '            if(a1>=bootBase && a1<bootEnd && ((mr&1u) || (bootStride && st1==bootStride)) && tbDirectPipeCount<8) {\n'
         '                tbDirectPipes[tbDirectPipeCount++]={s.off+0x1cu,s.off+0x28u,a1-bootBase,s.bit};\n'
         '                tbDirectFlushMask|=s.bit;\n'
         '                printf("TB710FU GopDisplay: direct pipe %s rec1 off=%x addr=%08x delta=%x stride=%u mr=%x bit=%08x\\n",\n'
         '                       s.name,s.off,a1,a1-bootBase,st1,mr,s.bit);\n'
         '            }\n'
         '        }\n'
         '        tbDirectCtlCount=0;\n'
         '        for(unsigned c=0;c<4;++c) {\n'
         '            const uint32_t base=0x15000u+c*0x1000u;\n'
         '            const uint32_t intf=mdp[(base+0xf4u)/4u];\n'
         '            if(intf && tbDirectCtlCount<4) {\n'
         '                tbDirectCtlFlush[tbDirectCtlCount++]=base+0x18u;\n'
         '                printf("TB710FU GopDisplay: direct ctl%u active intf=%08x flush_off=%x\\n",c,intf,base+0x18u);\n'
         '            }\n'
         '        }\n'
         '        if(tbDirectCtlCount==0) { tbDirectCtlFlush[0]=kCtlFlush; tbDirectCtlCount=1; }\n'
         '        if(tbDirectPipeCount==0) {\n'
         '            tbDirectPipes[0]={0x4014u,0x4024u,0,1u<<0};\n'
         '            tbDirectPipes[1]={0x6014u,0x6024u,0,1u<<1};\n'
         '            tbDirectPipeCount=2; tbDirectFlushMask=0x3u;\n'
         '            printf("TB710FU GopDisplay: direct pipe fallback VIG0+VIG1 boot=%08x..%08x\\n",bootBase,bootEnd);\n'
         '        }\n'
         '    }\n'),
        ('        if(mode<2 || !&native_ufs_dpu_map || !&native_ufs_dpu_state || !(native_ufs_dpu_state>>31) || !primary)return;\n',
         '        if(mode<2 || !&native_ufs_dpu_map || !&native_ufs_dpu_state || !(native_ufs_dpu_state>>31) || !primary) {\n'
         '            printf("TB710FU GopDisplay: direct refused mode=%u map=%d state=%d armed=%d primary=%d dpu_state=%08x\\n",\n'
         '                   mode,(&native_ufs_dpu_map)?1:0,(&native_ufs_dpu_state)?1:0,\n'
         '                   (&native_ufs_dpu_state)?((native_ufs_dpu_state>>31)?1:0):0,primary?1:0,\n'
         '                   (&native_ufs_dpu_state)?(unsigned)native_ufs_dpu_state:0U);\n'
         '            return;\n'
         '        }\n'
         '        printf("TB710FU GopDisplay: direct armed mode=%u dpu_state=%08x primary=%d\\n",\n'
         '               mode,(&native_ufs_dpu_state)?(unsigned)native_ufs_dpu_state:0U,primary?1:0);\n'),
        ('        mdp=reinterpret_cast<volatile uint32_t *>(mdpMap->getVirtualAddress());\n'
         '        directOn=true;gDirectDisplay=this;\n',
         '        mdp=reinterpret_cast<volatile uint32_t *>(mdpMap->getVirtualAddress());\n'
         '        tbProbeDirectPipes();\n'
         '        unsigned pipeMode=1;PE_parse_boot_argn("gop-direct-pipeline",&pipeMode,sizeof(pipeMode));\n'
         '        gopDirectPipeline=(pipeMode!=0);\n'
         '        unsigned irqMode=1;PE_parse_boot_argn("gop-fence-irq",&irqMode,sizeof(irqMode));\n'
         '        gopFenceIrq=(irqMode!=0);\n'
         '        unsigned surfMode=1;PE_parse_boot_argn("gop-surface-fence",&surfMode,sizeof(surfMode));\n'
         '        gopSurfaceFence=(surfMode!=0);\n'
         '        unsigned timedMode=0;PE_parse_boot_argn("gop-timed-present",&timedMode,sizeof(timedMode));\n'
         '        gopTimedPresent=(timedMode!=0);\n'
         '        if(gopFenceIrq && &native_adreno_register_display_wake) {\n'
         '            fenceWakeSource=IOInterruptEventSource::interruptEventSource(this,&NativeLegacyDisplay::fenceWakeFired);\n'
         '            if(fenceWakeSource) {\n'
         '                if(loop->addEventSource(fenceWakeSource)==kIOReturnSuccess) {\n'
         '                    fenceWakeSource->enable();\n'
         '                    native_adreno_register_display_wake(&NativeLegacyDisplay::fenceWakeCallback,this);\n'
         '                } else {\n'
         '                    OSSafeReleaseNULL(fenceWakeSource);\n'
         '                }\n'
         '            }\n'
         '        }\n'
         '        for(auto &tk:takenSwaps)tk={};\n'
         '        takeSeq=0;resetScanReturn();clearStaged();\n'
         '        tb710fu_period_reset(&periodEst);measuredPeriod=0;lastConfirmedLatchAbs=0;\n'
         '        directOn=true;gDirectDisplay=this;\n'
         '        printf("TB710FU GopDisplay: direct live mdp=%p pages=%p pipes=%u mask=%08x ctls=%u pipe=%u irq=%u surf=%u timed=%u\\n",\n'
         '               (void *)mdp,(void *)directPages,tbDirectPipeCount,tbDirectFlushMask,tbDirectCtlCount,\n'
         '               gopDirectPipeline?1u:0u,(gopFenceIrq && fenceWakeSource)?1u:0u,gopSurfaceFence?1u:0u,gopTimedPresent?1u:0u);\n'),
        ('        if(!mdpMap || !directPages || !latchTimer || !fenceTimer || loop->addEventSource(fenceTimer)!=kIOReturnSuccess || loop->addEventSource(latchTimer)!=kIOReturnSuccess) {\n',
         '        if(!mdpMap || !directPages || !latchTimer || !fenceTimer || loop->addEventSource(fenceTimer)!=kIOReturnSuccess || loop->addEventSource(latchTimer)!=kIOReturnSuccess) {\n'
         '            printf("TB710FU GopDisplay: direct setup failed mdp=%d pages=%d latch=%d fence=%d\\n",\n'
         '                   mdpMap?1:0,directPages?1:0,latchTimer?1:0,fenceTimer?1:0);\n'),
        ('    void flip(uint32_t iova,uint32_t stride) {\n'
         '        shownStride=stride;\n'
         '        for(uint32_t vig:kVig){mdp[(vig+0x14)/4]=iova;mdp[(vig+0x24)/4]=stride&0xffff;}\n'
         '        __asm__ volatile("dsb sy" ::: "memory");\n'
         '        mdp[kCtlFlush/4]=0x3;\n'
         '        __asm__ volatile("dsb sy" ::: "memory");\n'
         '    }\n',
         '    bool tbDirectLatchReady() const {\n'
         '        for(unsigned c=0;c<tbDirectCtlCount;++c)\n'
         '            if(mdp[tbDirectCtlFlush[c]/4u]&tbDirectFlushMask)return false;\n'
         '        if(tbDirectCtlCount==0)return false;\n'
         '        if(tbFlipHaveFrames) {\n'
         '            if(mdp[0x350acu/4u]==tbFlipFrame[0] || mdp[0x360acu/4u]==tbFlipFrame[1]) {\n'
         '                native_legacy_pipe_stats[6]=native_legacy_pipe_stats[6]+1;\n'
         '                return false;\n'
         '            }\n'
         '        }\n'
         '        return true;\n'
         '    }\n'
         '    void tbEnsureDirectCoherent(int slot,uint64_t offset,uint64_t bytes) {\n'
         '        if(slot<0 || slot>=int(kDirectSlots) || !directSlots[slot].memory)return;\n'
         '        if(tbSlotUncached[slot]) {\n'
         '            native_legacy_pipe_stats[4]=native_legacy_pipe_stats[4]+1;\n'
         '            return;\n'
         '        }\n'
         '        native_legacy_clean_direct_descriptor(directSlots[slot].memory,offset,bytes);\n'
         '        native_legacy_pipe_stats[5]=native_legacy_pipe_stats[5]+1;\n'
         '    }\n'
         '    void tbRestoreVigScaling() {\n'
         '        if(!tbScaledActive || !mdp)return;\n'
         '        for(unsigned i=0;i<tbVigSavedCount;++i) {\n'
         '            const TbVigSaved &v=tbVigSaved[i];\n'
         '            const uint32_t p=v.off;\n'
         '            mdp[(p+0x00u)/4u]=v.srcSize;\n'
         '            mdp[(p+0x08u)/4u]=v.srcXy;\n'
         '            mdp[(p+0x0cu)/4u]=v.outSize;\n'
         '            mdp[(p+0x10u)/4u]=v.outXy;\n'
         '            mdp[(p+0x38u)/4u]=v.opMode;\n'
         '            mdp[(p+0x100u)/4u]=0u;mdp[(p+0x104u)/4u]=0u;mdp[(p+0x108u)/4u]=v.srcSize;\n'
         '            mdp[(p+0x110u)/4u]=0u;mdp[(p+0x114u)/4u]=0u;mdp[(p+0x118u)/4u]=v.srcSize;\n'
         '            mdp[(p+0x120u)/4u]=0u;mdp[(p+0x124u)/4u]=0u;mdp[(p+0x128u)/4u]=v.srcSize;\n'
         '            mdp[(p+0xa04u)/4u]=v.qseedOp;\n'
         '        }\n'
         '        tbScaledActive=false;\n'
         '    }\n'
         '    void tbApplyVigScaling(uint32_t width,uint32_t height,uint32_t sx,uint32_t sy,uint32_t sw,uint32_t sh) {\n'
         '        if(tbVigSavedCount!=4u || !width || !height || !sw || !sh || !mdp)return;\n'
         '        const uint32_t sliceW=width/4u;\n'
         '        const uint32_t stepX=static_cast<uint32_t>((uint64_t(sw)<<21)/width);\n'
         '        const uint32_t stepY=static_cast<uint32_t>((uint64_t(sh)<<21)/height);\n'
         '        for(unsigned i=0;i<4u;++i) {\n'
         '            const TbVigSaved &v=tbVigSaved[i];\n'
         '            const uint32_t p=v.off, q=p+0xa00u;\n'
         '            const uint32_t ox0=i*sliceW, ox1=ox0+sliceW;\n'
         '            const uint64_t p0=uint64_t(ox0)*uint64_t(stepX);\n'
         '            const uint32_t relX0=static_cast<uint32_t>(p0>>21);\n'
         '            const uint32_t initX=static_cast<uint32_t>(p0&((1u<<21)-1u));\n'
         '            const uint64_t pEnd=uint64_t(ox1-1u)*uint64_t(stepX);\n'
         '            uint32_t relX1=static_cast<uint32_t>(pEnd>>21)+3u;\n'
         '            if(relX1>sw)relX1=sw;\n'
         '            if(relX1<=relX0)relX1=relX0+1u;\n'
         '            const uint32_t srcX=sx+relX0, srcW=relX1-relX0;\n'
         '            const uint32_t srcSize=(sh<<16)|srcW;\n'
         '            const uint32_t outSize=(height<<16)|sliceW;\n'
         '            mdp[(p+0x00u)/4u]=srcSize;\n'
         '            mdp[(p+0x08u)/4u]=(sy<<16)|srcX;\n'
         '            mdp[(p+0x0cu)/4u]=v.outSize;\n'
         '            mdp[(p+0x10u)/4u]=v.outXy;\n'
         '            mdp[(p+0x38u)/4u]=v.opMode|(1u<<31);\n'
         '            mdp[(p+0x100u)/4u]=0u;mdp[(p+0x104u)/4u]=0u;mdp[(p+0x108u)/4u]=srcSize;\n'
         '            mdp[(p+0x110u)/4u]=0u;mdp[(p+0x114u)/4u]=0u;mdp[(p+0x118u)/4u]=srcSize;\n'
         '            mdp[(p+0x120u)/4u]=0u;mdp[(p+0x124u)/4u]=0u;mdp[(p+0x128u)/4u]=srcSize;\n'
         '            mdp[(q+0x90u)/4u]=initX&0x1fffffu;\n'
         '            mdp[(q+0x94u)/4u]=0u;\n'
         '            mdp[(q+0x98u)/4u]=initX&0x1fffffu;\n'
         '            mdp[(q+0x9cu)/4u]=0u;\n'
         '            mdp[(q+0x10u)/4u]=stepX&0xffffffu;\n'
         '            mdp[(q+0x14u)/4u]=stepY&0xffffffu;\n'
         '            mdp[(q+0x18u)/4u]=stepX&0xffffffu;\n'
         '            mdp[(q+0x1cu)/4u]=stepY&0xffffffu;\n'
         '            mdp[(q+0x20u)/4u]=0x02040204u;\n'
         '            mdp[(q+0x40u)/4u]=srcSize;\n'
         '            mdp[(q+0x44u)/4u]=srcSize;\n'
         '            mdp[(q+0x48u)/4u]=outSize;\n'
         '            mdp[(q+0x04u)/4u]=(1u<<0)|(3u<<16)|(1u<<14)|(1u<<10)|(1u<<29)|(1u<<31);\n'
         '        }\n'
         '        tbScaledActive=true;\n'
         '    }\n'
         '    void flip(uint32_t iova,uint32_t stride,uint32_t sx=0,uint32_t sy=0,uint32_t sw=0,uint32_t sh=0) {\n'
         '        // Snapshot both dual-DSI INTF frame counters before CTL_FLUSH so latch\n'
         '        // completion proves both DSI0 (left) and DSI1 (right) stepped past this flip.\n'
         '        tbFlipFrame[0]=mdp[0x350acu/4u];\n'
         '        tbFlipFrame[1]=mdp[0x360acu/4u];\n'
         '        tbFlipHaveFrames=(tbFlipFrame[0]!=0 && tbFlipFrame[1]!=0);\n'
         '        shownStride=stride;\n'
         '        for(unsigned i=0;i<tbDirectPipeCount;++i) {\n'
         '            const TbDirectPipe &p=tbDirectPipes[i];\n'
         '            mdp[p.addrOff/4u]=iova+p.delta;\n'
         '            mdp[p.strideOff/4u]=(mdp[p.strideOff/4u]&0xffff0000u)|(stride&0xffffu);\n'
         '        }\n'
         '        uint32_t fw=0,fh=0;getDisplayDimensions(&fw,&fh);\n'
         '        const bool scaled=(sw && sh && (sx!=0 || sy!=0 || sw!=fw || sh!=fh));\n'
         '        if(scaled) tbApplyVigScaling(fw,fh,sx,sy,sw,sh);\n'
         '        else if(tbScaledActive) tbRestoreVigScaling();\n'
         '        __asm__ volatile("dsb sy" ::: "memory");\n'
         '        for(unsigned c=0;c<tbDirectCtlCount;++c) mdp[tbDirectCtlFlush[c]/4u]=tbDirectFlushMask;\n'
         '        __asm__ volatile("dsb sy" ::: "memory");\n'
         '    }\n'),
        ('        if((mdp[kCtlFlush/4]&0x3) && ns<50000000ull){latchTimer->setTimeoutUS(500);return;}\n',
         '        if(!tbDirectLatchReady() && ns<50000000ull){latchTimer->setTimeoutUS(150);return;}\n'),
        ('        flip(kBootIova,kBootStride);directBoot=true;shownSlot=-1;\n',
         '        tb710fu_gop_blank_now();\n'
         '        flip(tbDirectBootIova,tbDirectBootStride);directBoot=true;shownSlot=-1;\n'
         '        native_legacy_blank_power(true);\n'),
        # Upstream UniXNU/GopFramebuffer@d0848aa9: advertise SupportRelbufInfoCb so WindowServer
        # registers its buffer-release callback at display+0x2098 (eliminating relbuf=0 stalls).
        ('                if(valid)native_legacy_hotplug_notify(this,1);\n',
         '                if(valid && legacyRelbufInfoEnabled())setProperty("SupportRelbufInfoCb",1ULL,32);\n'
         '                if(valid){unsigned norot=1;PE_parse_boot_argn("tb710fu-fb-norot",&norot,sizeof(norot));if(norot)setProperty("IOMFBSupportsRotation",kOSBooleanFalse);}\n'
         '                if(valid)native_legacy_hotplug_notify(this,1);\n'),
    )
    for before, after in direct_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp direct patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    # Fix two CPU-scanout defects observed on TB710FU Stage 4B v4:
    # 1. WindowServer submits swaps as soon as its Metal command buffer is scheduled,
    #    before Adreno 750 finishes rendering. Upstream only called gpuWrote() on the
    #    directOn (DPU scanout) path, so the cpu8 copy read half-drawn / black HUDs.
    #    Create fenceTimer unconditionally and wait on gpuWrote(request) before copying.
    # 2. Upstream mapped and unmapped 6,400 pages (25.6 MB) on every swap, causing
    #    per-frame 8-CPU TLB shootdowns and severe animation stutter. Cache up to 4
    #    read-only IOMemoryMap views (matching WindowServer's swapchain) and release
    #    them on LRU eviction, stop(), and free(). Narrow flush_dcache64 to the active
    #    plane bytes.
    perf_patches = (
        ('    IOTimerEventSource *fenceTimer=nullptr;\n',
         '    IOTimerEventSource *fenceTimer=nullptr;\n'
         '    struct TbSourceView {IOMemoryDescriptor *memory;IOMemoryMap *view;uint64_t used;};\n'
         '    static constexpr unsigned kTbSources=4;\n'
         '    TbSourceView tbSources[kTbSources]={};\n'
         '    uint64_t tbSourceClock=0;\n'
         '    static bool tbGopFenceWaitEnabled() {\n'
         '        static int cached=-1;\n'
         '        if(cached<0) {\n'
         '            unsigned gpuMetal=0,wait=1;\n'
         '            PE_parse_boot_argn("gpu-metal",&gpuMetal,sizeof(gpuMetal));\n'
         '            PE_parse_boot_argn("tb710fu-gop-fence-wait",&wait,sizeof(wait));\n'
         '            cached=(gpuMetal!=0 && wait!=0)?1:0;\n'
         '        }\n'
         '        return cached!=0;\n'
         '    }\n'
         '    void tbClearSources() {\n'
         '        for(unsigned i=0;i<kTbSources;++i) {\n'
         '            OSSafeReleaseNULL(tbSources[i].view);\n'
         '            OSSafeReleaseNULL(tbSources[i].memory);\n'
         '            tbSources[i].used=0;\n'
         '        }\n'
         '    }\n'
         '    IOMemoryMap *tbMapSource(IOMemoryDescriptor *memory) {\n'
         '        if(!memory)return nullptr;\n'
         '        ++tbSourceClock;\n'
         '        for(unsigned i=0;i<kTbSources;++i) {\n'
         '            if(tbSources[i].memory==memory && tbSources[i].view) {\n'
         '                tbSources[i].used=tbSourceClock;\n'
         '                return tbSources[i].view;\n'
         '            }\n'
         '        }\n'
         '        unsigned pick=0;\n'
         '        for(unsigned i=0;i<kTbSources;++i) {\n'
         '            if(!tbSources[i].view){pick=i;break;}\n'
         '            if(tbSources[i].used<tbSources[pick].used)pick=i;\n'
         '        }\n'
         '        IOMemoryMap *view=memory->map(kIOMapAnywhere|kIOMapReadOnly|kIOMapCopybackCache);\n'
         '        if(!view || !view->getVirtualAddress()){OSSafeReleaseNULL(view);return nullptr;}\n'
         '        OSSafeReleaseNULL(tbSources[pick].view);\n'
         '        OSSafeReleaseNULL(tbSources[pick].memory);\n'
         '        memory->retain();\n'
         '        tbSources[pick]={memory,view,tbSourceClock};\n'
         '        return view;\n'
         '    }\n'),
        ('    void free() override {stopVsync();if(logicalPM){PMstop();logicalPM=false;}primary=false;OSSafeReleaseNULL(bootMapping);native_legacy_parent_free(this);}\n',
         '    void free() override {stopVsync();tbClearSources();if(logicalPM){PMstop();logicalPM=false;}primary=false;OSSafeReleaseNULL(bootMapping);native_legacy_parent_free(this);}\n'),
        ('    void stop(IOService *provider) override {\n'
         '        stopVsync();\n',
         '    void stop(IOService *provider) override {\n'
         '        stopVsync();tbClearSources();\n'),
        ('        startVsync();startDirect();return true;\n',
         '        startVsync();startDirect();\n'
         '        if(!fenceTimer) {\n'
         '            IOWorkLoop *loop=getWorkLoop();\n'
         '            IOTimerEventSource *timer=loop?IOTimerEventSource::timerEventSource(this,&NativeLegacyDisplay::fenceFired):nullptr;\n'
         '            if(timer && loop->addEventSource(timer)==kIOReturnSuccess)fenceTimer=timer;\n'
         '            else OSSafeReleaseNULL(timer);\n'
         '        }\n'
         '        return true;\n'),
        ('        IOMemoryMap *source=memory->map(kIOMapAnywhere|kIOMapReadOnly|kIOMapCopybackCache);\n'
         '        if(!source || !source->getVirtualAddress() || source->getLength()<allocation) {\n'
         '            OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnNoMemory,request,0);return;\n'
         '        }\n'
         '        uint64_t sourceOffset=0,sourceBytes=0;\n'
         '        const uintptr_t sourceAddress=(uintptr_t)source->getVirtualAddress();\n'
         '        if(!tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,source->getLength(),&sourceOffset,&sourceBytes) ||\n'
         '           sourceOffset>UINTPTR_MAX-sourceAddress) {\n'
         '            OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '        }\n'
         '        const void *sourcePixels=(const void *)(sourceAddress+sourceOffset);\n'
         '        flush_dcache64((addr64_t)source->getVirtualAddress(),(unsigned)source->getLength(),false);\n',
         '        if(fenceTimer && tbGopFenceWaitEnabled() && !gpuWrote(request)){transferred=true;return;}\n'
         '        IOMemoryMap *source=tbMapSource(memory);\n'
         '        if(!source || !source->getVirtualAddress() || source->getLength()<allocation) {\n'
         '            native_legacy_transfer_observed(kIOReturnNoMemory,request,0);return;\n'
         '        }\n'
         '        uint64_t sourceOffset=0,sourceBytes=0;\n'
         '        const uintptr_t sourceAddress=(uintptr_t)source->getVirtualAddress();\n'
         '        if(!tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,source->getLength(),&sourceOffset,&sourceBytes) ||\n'
         '           sourceOffset>UINTPTR_MAX-sourceAddress) {\n'
         '            native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '        }\n'
         '        const void *sourcePixels=(const void *)(sourceAddress+sourceOffset);\n'
         '        flush_dcache64((addr64_t)sourcePixels,(unsigned)sourceBytes,false);\n'),
        ('            if(!native_legacy_prepare_scanout()) {OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;}\n',
         '            if(!native_legacy_prepare_scanout()) {native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;}\n'),
        ('            if(!convertHalfRows(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),bootMapping->getLength(),video.v_rowBytes,\n'
         '                sourcePixels,sourceBytes,sourceStride,width,height)) {\n'
         '                OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '            }\n',
         '            if(!convertHalfRows(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),bootMapping->getLength(),video.v_rowBytes,\n'
         '                sourcePixels,sourceBytes,sourceStride,width,height)) {\n'
         '                native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '            }\n'),
        ('            shadowValid=false;OSSafeReleaseNULL(source);transferred=true;countFormat(9);\n',
         '            shadowValid=false;transferred=true;countFormat(9);\n'),
        ('        if(!native_legacy_copy_layout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),\n'
         '            bootMapping->getLength(),video.v_rowBytes,reinterpret_cast<const void *>(source->getVirtualAddress()),\n'
         '            source->getLength(),sourceStride,width,height)) {\n'
         '            OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '        }\n'
         '        if(!native_legacy_prepare_scanout()) {\n'
         '            OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;\n'
         '        }\n',
         '        if(!native_legacy_copy_layout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),\n'
         '            bootMapping->getLength(),video.v_rowBytes,sourcePixels,\n'
         '            sourceBytes,sourceStride,width,height)) {\n'
         '            native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '        }\n'
         '        if(!native_legacy_prepare_scanout()) {\n'
         '            native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;\n'
         '        }\n'),
        ('                if(captureFrame)native_legacy_gop_frame_abort();\n'
         '                OSSafeReleaseNULL(source);native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n',
         '                if(captureFrame)native_legacy_gop_frame_abort();\n'
         '                native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'),
        ('        OSSafeReleaseNULL(source);transferred=true;countFormat(8);\n',
         '        transferred=true;countFormat(8);\n'),
    )
    for before, after in perf_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp perf patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    # Port upstream UniXNU/GopFramebuffer C2 FrameInfo contract (68777bb9, a5bb76c1, d0848aa9),
    # 3-stage direct-scanout pipeline overlap + ScanReturn zero-tearing verifier (558108cd),
    # and GPU primary-IRQ display fence wake so WindowServer runs full 120 Hz pipelined swaps
    # instead of serializing render -> poll -> latch -> retire at ~34 FPS.
    c2_pipeline_patches = (
        ('#include <IOKit/IOTimerEventSource.h>\n',
         '#include <IOKit/IOTimerEventSource.h>\n'
         '#include <IOKit/IOInterruptEventSource.h>\n'),
        ('extern "C" {volatile uint32_t native_legacy_direct[14];}\n',
         'extern "C" {volatile uint32_t native_legacy_direct[14];}\n'
         'extern "C" {\n'
         'volatile uint64_t native_legacy_c2_stats[8];\n'
         'volatile uint32_t native_legacy_scan_return[3];\n'
         'volatile uint32_t native_legacy_frame_lag[8];\n'
         'volatile uint64_t native_legacy_pipe_stats[8];\n'
         'volatile uint64_t native_legacy_e1_stats[8];\n'
         '}\n'),
        ('    struct DirectSlot {OSObject *surface;IOMemoryDescriptor *memory;uint32_t iova;uint64_t used,physical;};\n',
         '    struct DirectSlot {OSObject *surface;IOMemoryDescriptor *memory;uint32_t iova;uint64_t used,physical,midPhysical,lastPhysical;};\n'),
        ('    void removeValidated(const OriginalLegacySwapRequest *request) {for(unsigned i=0;i<8;++i)if(validated[i]==request){validated[i]=nullptr;validatedAt[i]=0;traceRequestIds[i]=0;}}\n',
         '    void removeValidated(const OriginalLegacySwapRequest *request) {for(unsigned i=0;i<8;++i)if(validated[i]==request){validated[i]=nullptr;validatedAt[i]=0;validatedAtMach[i]=0;traceRequestIds[i]=0;}}\n'),
        ('    uint64_t validatedAt[8];   // no initializer: IOKit objects are allocated zeroed, and a member memset would push the constructor\'s call to the original C2 out of the binding check\'s window\n',
         '    uint64_t validatedAt[8];   // no initializer: IOKit objects are allocated zeroed, and a member memset would push the constructor\'s call to the original C2 out of the binding check\'s window\n'
         '    uint64_t validatedAtMach[8];\n'
         '    uint64_t validatedMachAt(const OriginalLegacySwapRequest *request) const {\n'
         '        for(unsigned i=0;i<8;++i)if(validated[i]==request)return validatedAtMach[i];\n'
         '        return 0;\n'
         '    }\n'),
        ('    void addValidated(const OriginalLegacySwapRequest *request) {\n'
         '        if(isValidated(request))return;\n'
         '        for(unsigned i=0;i<8;++i)if(!validated[i]){validated[i]=request;validatedAt[i]=nowUs();return;}\n'
         '        validated[0]=request;validatedAt[0]=nowUs();\n'
         '    }\n',
         '    void addValidated(const OriginalLegacySwapRequest *request) {\n'
         '        if(isValidated(request))return;\n'
         '        const uint64_t nowMach=mach_absolute_time();\n'
         '        for(unsigned i=0;i<8;++i)if(!validated[i]){validated[i]=request;validatedAt[i]=nowUs();validatedAtMach[i]=nowMach;return;}\n'
         '        validated[0]=request;validatedAt[0]=nowUs();validatedAtMach[0]=nowMach;\n'
         '    }\n'),
        ('    uint64_t vsyncInterval=0,vsyncNext=0,lastVsync=0;\n',
         '    uint64_t vsyncInterval=0,vsyncNext=0,lastVsync=0;\n'
         '    uint64_t measuredPeriod=0,lastConfirmedLatchAbs=0;\n'
         '    Tb710fuPeriodEstimator periodEst;\n'
         '    bool gopTimedPresent=false,timedKickDeferred=false;\n'),
        ('    int shownSlot=-1,pendingSlot=-1;\n'
         '    uint32_t shownStride=0;\n',
         '    int shownSlot=-1,pendingSlot=-1,stagedSlot=-1;\n'
         '    uint32_t shownStride=0,stagedStride=0,stagedPlaneIova=0;\n'
         '    uint32_t stagedSx=0,stagedSy=0,stagedSw=0,stagedSh=0;\n'
         '    uint64_t stagedOffset=0,stagedBytes=0;\n'
         '    const OriginalLegacySwapRequest *stagedRequest=nullptr;\n'
         '    bool stagedReady=false;\n'
         '    bool gopDirectPipeline=false,gopFenceIrq=false,gopSurfaceFence=false,fenceWatchArmed=false;\n'
         '    bool e1HaveSurf=false;\n'
         '    uint32_t e1SurfTarget[2]={0,0},e1SurfEpoch=0;\n'
         '    uint16_t e1Flags=0;\n'
         '    uint64_t e1StartUs=0,e1SurfReadyUs=0;\n'
         '    IOInterruptEventSource *fenceWakeSource=nullptr;\n'
         '    struct Taken { const OriginalLegacySwapRequest *request; uint64_t seq; };\n'
         '    Taken takenSwaps[8];\n'
         '    uint64_t takeSeq=0;\n'
         '    struct ScanSlot { uint64_t seq; const void *page; };\n'
         '    ScanSlot scanTaken[8];\n'
         '    const void *scanLastPage=nullptr;\n'
         '    unsigned scanNextTaken=0;\n'
         '    static const void *scanBlankPtr() { static const char b=0; return &b; }\n'
         '    uint64_t take(const OriginalLegacySwapRequest *request) {\n'
         '        for(const Taken &t:takenSwaps)if(t.request==request)return t.seq;\n'
         '        for(Taken &t:takenSwaps)if(!t.request){t={request,++takeSeq};return t.seq;}\n'
         '        takenSwaps[0]={request,++takeSeq};return takenSwaps[0].seq;\n'
         '    }\n'
         '    void untake(const OriginalLegacySwapRequest *request) {\n'
         '        for(Taken &t:takenSwaps)if(t.request==request)t={};\n'
         '    }\n'
         '    uint64_t seqOf(const OriginalLegacySwapRequest *request) const {\n'
         '        for(const Taken &t:takenSwaps)if(request && t.request==request)return t.seq;\n'
         '        return 0;\n'
         '    }\n'
         '    const OriginalLegacySwapRequest *firstUntaken() const {\n'
         '        for(const OriginalLegacySwapRequest *r=pendingSwapRequest();r;r=queuedAfter(r)) {\n'
         '            if(!seqOf(r))return r;\n'
         '        }\n'
         '        return nullptr;\n'
         '    }\n'
         '    void resetScanReturn() {\n'
         '        for(ScanSlot &s:scanTaken)s={0,nullptr};\n'
         '        scanLastPage=nullptr;scanNextTaken=0;\n'
         '    }\n'
         '    void noteScanTaken(const OriginalLegacySwapRequest *request,const void *page) {\n'
         '        if(!request || seqOf(request))return;\n'
         '        const uint64_t seq=take(request);\n'
         '        scanTaken[scanNextTaken++&7u]={seq,page};\n'
         '    }\n'
         '    int scanSlotOf(const void *page) const {\n'
         '        if(!page || page==scanBlankPtr())return -1;\n'
         '        for(unsigned k=0;k<kDirectSlots;++k)if(directSlots[k].memory==page)return int(k);\n'
         '        return -1;\n'
         '    }\n'
         '    void scanReturnRetired(const OriginalLegacySwapRequest *request) {\n'
         '        const uint64_t seq=seqOf(request);\n'
         '        if(!seq)return;\n'
         '        const void *page=nullptr;\n'
         '        for(ScanSlot &s:scanTaken) {\n'
         '            if(s.seq==seq){page=s.page;s={0,nullptr};}\n'
         '        }\n'
         '        untake(request);\n'
         '        const void *back=(scanLastPage && page && scanLastPage!=page)?scanLastPage:nullptr;\n'
         '        scanLastPage=page;\n'
         '        if(!back || back==scanBlankPtr())return;\n'
         '        __atomic_fetch_add(&native_legacy_scan_return[1],1u,__ATOMIC_RELAXED);\n'
         '        __atomic_fetch_add(&native_legacy_scan_return[0],1u,__ATOMIC_RELAXED);\n'
         '        const int entry=scanSlotOf(back);\n'
         '        if(entry>=0 && (entry==shownSlot || entry==pendingSlot || entry==stagedSlot)) {\n'
         '            const uint32_t ovl=__atomic_fetch_add(&native_legacy_scan_return[2],1u,__ATOMIC_RELAXED);\n'
         '            if(ovl<16u) {\n'
         '                IOLog("TB710FU GopDisplay: scan return overlap #%u slot=%d seq=%llu shown=%d pending=%d staged=%d\\n",\n'
         '                      ovl+1,entry,(unsigned long long)seq,shownSlot,pendingSlot,stagedSlot);\n'
         '            }\n'
         '        }\n'
         '    }\n'
         '    void clearStaged() {\n'
         '        stagedRequest=nullptr;stagedSlot=-1;stagedStride=0;stagedPlaneIova=0;\n'
         '        stagedSx=0;stagedSy=0;stagedSw=0;stagedSh=0;\n'
         '        stagedOffset=0;stagedBytes=0;stagedReady=false;\n'
         '    }\n'
         '    void disarmFenceWatch() {\n'
         '        if(fenceWatchArmed) {\n'
         '            fenceWatchArmed=false;\n'
         '            if(&native_adreno_disarm_display_watch)native_adreno_disarm_display_watch();\n'
         '        }\n'
         '    }\n'
         '    static void fenceWakeCallback(void *ctx) {\n'
         '        auto *d=static_cast<NativeLegacyDisplay *>(ctx);\n'
         '        if(d && d->fenceWakeSource)d->fenceWakeSource->interruptOccurred(nullptr,nullptr,0);\n'
         '    }\n'
         '    static void fenceWakeFired(OSObject *owner,IOInterruptEventSource *,int) {\n'
         '        static_cast<NativeLegacyDisplay *>(owner)->fenceTick(true);\n'
         '    }\n'
         '    bool presentNotDue(const OriginalLegacySwapRequest *request) {\n'
         '        if(!gopTimedPresent || !request || !vsyncInterval || (!vsyncArmed && !latchRequest))return false;\n'
         '#if defined(NATIVE_LEGACY_MACOS) && NATIVE_LEGACY_MACOS\n'
         '        uint64_t requested=0;\n'
         '        memcpy(&requested,reinterpret_cast<const unsigned char *>(request)+kRequestSwapInfoA,sizeof(requested));\n'
         '        if(!requested)return false;\n'
         '        uint64_t horizon=0;nanoseconds_to_absolutetime(1000000000ull,&horizon);\n'
         '        const uint64_t nowCont=mach_continuous_time();\n'
         '        const uint64_t nowAbs=mach_absolute_time();\n'
         '        const uint64_t effPeriod=measuredPeriod?measuredPeriod:vsyncInterval;\n'
         '        const uint64_t anchor=lastConfirmedLatchAbs?lastConfirmedLatchAbs:lastVsync;\n'
         '        if(tb710fu_timed_present_due(requested,nowAbs,nowCont,anchor,effPeriod,horizon,validatedMachAt(request),measuredPeriod!=0))return false;\n'
         '        timedKickDeferred=true;\n'
         '        native_legacy_pipe_stats[7]=native_legacy_pipe_stats[7]+1;\n'
         '        return true;\n'
         '#else\n'
         '        (void)request;\n'
         '        return false;\n'
         '#endif\n'
         '    }\n'),
        ('            if(int(k)==shownSlot || int(k)==pendingSlot)continue;\n',
         '            if(int(k)==shownSlot || int(k)==pendingSlot || int(k)==stagedSlot)continue;\n'),
        ('        slot={surface,memory,iova,directClock,directPages[0]};\n'
         '        native_legacy_direct[1]=native_legacy_direct[1]+1;\n',
         '        const uint64_t firstPa=count?directPages[0]:0;\n'
         '        const uint64_t midPa=count?directPages[count/2]:0;\n'
         '        const uint64_t lastPa=count?directPages[count-1]:0;\n'
         '        slot={surface,memory,iova,directClock,firstPa,midPa,lastPa};\n'
         '        tbSlotUncached[pick]=native_legacy_pages_uncached(directPages,count);\n'
         '        native_legacy_direct[1]=native_legacy_direct[1]+1;\n'),
        ('    bool gpuWrote(const OriginalLegacySwapRequest *request) {\n'
         '        traceGpuComplete=false;\n'
         '        if(fenceFor!=request) {\n'
         '            fenceFor=request;fenceTarget=0;fenceSince=0;fenceCaptured=false;fenceSlow=false;\n'
         '        }\n'
         '        uint32_t submitted=0,retired=0,detail[3]={0,0,4};\n'
         '        // Preserve the CPU-only backend when no GPU fence interface is linked.\n'
         '        if(!&native_adreno_fences_detail && !&native_adreno_fences) {\n'
         '            gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),0,0,0,0,0,0,0,4);return true;\n'
         '        }\n'
         '        const bool known=&native_adreno_fences_detail?native_adreno_fences_detail(&submitted,&retired,detail):\n'
         '            (&native_adreno_fences && native_adreno_fences(&submitted,&retired));\n'
         '        if(known && !fenceCaptured) {\n'
         '            fenceTarget=submitted;fenceCaptured=true;\n'
         '        }\n'
         '        if(known && int32_t(retired-fenceTarget)>=0) {\n'
         '            traceGpuComplete=true;\n'
         '            gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),1,fenceTarget,submitted,retired,0,detail[0],detail[1],detail[2]);\n'
         '            if(fenceSince)note(3,-1,request);\n'
         '            if(fenceSince) {\n'
         '                uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time()-fenceSince,&ns);\n'
         '                const uint32_t us=uint32_t(ns/1000);\n'
         '                native_legacy_direct[10]=native_legacy_direct[10]+us;\n'
         '                if(us>native_legacy_direct[11])native_legacy_direct[11]=us;\n'
         '                if(us>=8000)native_legacy_direct[13]=native_legacy_direct[13]+1;\n'
         '            }\n'
         '            fenceFor=nullptr;return true;\n'
         '        }\n'
         '        if(!fenceSince) {fenceSince=mach_absolute_time();native_legacy_direct[9]=native_legacy_direct[9]+1;stat(6);note(2,-1,request);}\n'
         '        uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time()-fenceSince,&ns);\n'
         '        if(ns>=250000000ull && !fenceSlow) {\n'
         '            gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),2,fenceTarget,submitted,retired,ns,detail[0],detail[1],detail[2]);\n'
         '            native_legacy_direct[12]=native_legacy_direct[12]+1;\n'
         '            fenceSlow=true;\n'
         '        }\n'
         '        gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),known?3:4,fenceTarget,submitted,retired,ns,detail[0],detail[1],detail[2]);\n'
         '        fenceTimer->setTimeoutUS(200);\n'
         '        return false;\n'
         '    }\n'
         '    static void fenceFired(OSObject *owner,IOTimerEventSource *) {static_cast<NativeLegacyDisplay *>(owner)->fenceTick();}\n'
         '    void fenceTick() {transferred=false;kickSwapQueue();}\n',
         '    bool gpuWrote(const OriginalLegacySwapRequest *request,const DirectSlot *slot=nullptr) {\n'
         '        traceGpuComplete=false;\n'
         '        if(fenceFor!=request) {\n'
         '            disarmFenceWatch();\n'
         '            fenceFor=request;fenceTarget=0;fenceSince=0;fenceCaptured=false;fenceSlow=false;\n'
         '            e1HaveSurf=false;e1SurfTarget[0]=e1SurfTarget[1]=0;e1SurfEpoch=0;\n'
         '            e1Flags=0;e1StartUs=0;e1SurfReadyUs=0;\n'
         '        }\n'
         '        uint32_t submitted=0,retired=0,detail[3]={0,0,4};\n'
         '        // Preserve the CPU-only backend when no GPU fence interface is linked.\n'
         '        if(!&native_adreno_surface_fence && !&native_adreno_fences_detail && !&native_adreno_fences) {\n'
         '            gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),0,0,0,0,0,0,0,4);return true;\n'
         '        }\n'
         '        NativeAdrenoSurfaceFenceInfo sfi={};\n'
         '        bool known=false;\n'
         '        const bool useE1Query=(&native_adreno_surface_fence!=nullptr) && (slot!=nullptr);\n'
         '        if(useE1Query) {\n'
         '            known=native_adreno_surface_fence(slot->physical,slot->midPhysical,slot->lastPhysical,&sfi);\n'
         '            submitted=sfi.global_submitted;retired=sfi.global_retired;\n'
         '            detail[0]=sfi.ring_done[0];detail[1]=sfi.ring_done[1];detail[2]=sfi.detail_state;\n'
         '        } else {\n'
         '            known=&native_adreno_fences_detail?native_adreno_fences_detail(&submitted,&retired,detail):\n'
         '                (&native_adreno_fences && native_adreno_fences(&submitted,&retired));\n'
         '        }\n'
         '        if(!known && detail[2]==0 && !fenceCaptured){fenceFor=nullptr;return true;}\n'
         '        if(known && !fenceCaptured) {\n'
         '            fenceTarget=submitted;fenceCaptured=true;\n'
         '            if(useE1Query) {\n'
         '                e1StartUs=nowUs();\n'
         '                e1SurfTarget[0]=sfi.surf_target[0];e1SurfTarget[1]=sfi.surf_target[1];\n'
         '                e1SurfEpoch=sfi.recovery_epoch;\n'
         '                e1Flags=uint16_t(sfi.flags&0xFu);\n'
         '                e1HaveSurf=true;\n'
         '                native_legacy_e1_stats[0]=native_legacy_e1_stats[0]+1;\n'
         '                if(sfi.flags&1u)native_legacy_e1_stats[4]=native_legacy_e1_stats[4]+1;\n'
         '                else {\n'
         '                    if(sfi.flags&2u)native_legacy_e1_stats[1]=native_legacy_e1_stats[1]+1;\n'
         '                    if(sfi.flags&4u)native_legacy_e1_stats[2]=native_legacy_e1_stats[2]+1;\n'
         '                    if(!(sfi.flags&6u))native_legacy_e1_stats[3]=native_legacy_e1_stats[3]+1;\n'
         '                }\n'
         '            }\n'
         '        }\n'
         '        const bool globalDone=known && fenceCaptured && int32_t(retired-fenceTarget)>=0;\n'
         '        bool surfDone=globalDone;\n'
         '        if(useE1Query && known && e1HaveSurf) {\n'
         '            if(sfi.recovery_epoch!=e1SurfEpoch) {\n'
         '                e1Flags|=uint16_t(1u<<4);\n'
         '                surfDone=globalDone;\n'
         '            } else if(e1Flags&1u) {\n'
         '                surfDone=globalDone;\n'
         '            } else {\n'
         '                const bool r0=(e1SurfTarget[0]==0) || (int32_t(sfi.ring_done[0]-e1SurfTarget[0])>=0);\n'
         '                const bool r1=(e1SurfTarget[1]==0) || (int32_t(sfi.ring_done[1]-e1SurfTarget[1])>=0);\n'
         '                surfDone=r0 && r1;\n'
         '            }\n'
         '            if(surfDone && !e1SurfReadyUs)e1SurfReadyUs=nowUs();\n'
         '        }\n'
         '        const bool done=(gopSurfaceFence && e1HaveSurf)?surfDone:globalDone;\n'
         '        if(done) {\n'
         '            disarmFenceWatch();\n'
         '            if(fenceTimer)fenceTimer->cancelTimeout();\n'
         '            traceGpuComplete=true;\n'
         '            gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),1,fenceTarget,submitted,retired,0,detail[0],detail[1],detail[2]);\n'
         '            if(fenceSince)note(3,-1,request);\n'
         '            if(fenceSince) {\n'
         '                uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time()-fenceSince,&ns);\n'
         '                if(ns>=1000000ull && &native_adreno_display_fence_wait)native_adreno_display_fence_wait();\n'
         '                const uint32_t us=uint32_t(ns/1000);\n'
         '                native_legacy_direct[10]=native_legacy_direct[10]+us;\n'
         '                if(us>native_legacy_direct[11])native_legacy_direct[11]=us;\n'
         '                if(us>=8000)native_legacy_direct[13]=native_legacy_direct[13]+1;\n'
         '            }\n'
         '            if(gopSurfaceFence && e1HaveSurf && !globalDone) {\n'
         '                native_legacy_e1_stats[5]=native_legacy_e1_stats[5]+1;\n'
         '                const uint64_t now=nowUs();\n'
         '                const uint64_t saved=(now>=e1SurfReadyUs && e1SurfReadyUs)?(now-e1SurfReadyUs):0;\n'
         '                if(saved) {\n'
         '                    native_legacy_e1_stats[6]=native_legacy_e1_stats[6]+saved;\n'
         '                    if(saved>native_legacy_e1_stats[7])native_legacy_e1_stats[7]=saved;\n'
         '                }\n'
         '            }\n'
         '            fenceFor=nullptr;return true;\n'
         '        }\n'
         '        if(!fenceSince) {fenceSince=mach_absolute_time();native_legacy_direct[9]=native_legacy_direct[9]+1;stat(6);note(2,-1,request);}\n'
         '        uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time()-fenceSince,&ns);\n'
         '        if(ns>=1000000ull && ns<17000000ull && &native_adreno_display_fence_wait)native_adreno_display_fence_wait();\n'
         '        if(ns>=250000000ull && !fenceSlow) {\n'
         '            gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),2,fenceTarget,submitted,retired,ns,detail[0],detail[1],detail[2]);\n'
         '            native_legacy_direct[12]=native_legacy_direct[12]+1;\n'
         '            fenceSlow=true;\n'
         '        }\n'
         '        gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),known?3:4,fenceTarget,submitted,retired,ns,detail[0],detail[1],detail[2]);\n'
         '        const bool useIrq=gopFenceIrq && known && fenceCaptured && fenceWakeSource && &native_adreno_arm_display_watch;\n'
         '        if(useIrq) {\n'
         '            const bool useSurf=gopSurfaceFence && e1HaveSurf && !(e1Flags&((1u<<0)|(1u<<4)));\n'
         '            fenceWatchArmed=true;\n'
         '            fenceTimer->setTimeoutUS(8000);\n'
         '            native_adreno_arm_display_watch(e1SurfTarget[0],e1SurfTarget[1],fenceTarget,useSurf);\n'
         '        } else {\n'
         '            fenceTimer->setTimeoutUS(200);\n'
         '        }\n'
         '        return false;\n'
         '    }\n'
         '    static void fenceFired(OSObject *owner,IOTimerEventSource *) {static_cast<NativeLegacyDisplay *>(owner)->fenceTick(false);}\n'
         '    void fenceTick(bool fromIrq=false) {\n'
         '        if(!fenceFor && !stagedRequest && !transferred)return;\n'
         '        if(fromIrq) {\n'
         '            if(fenceTimer)fenceTimer->cancelTimeout();\n'
         '            fenceWatchArmed=false;\n'
         '            if(fenceFor)native_legacy_pipe_stats[2]=native_legacy_pipe_stats[2]+1;\n'
         '        } else if(fenceWatchArmed) {\n'
         '            fenceWatchArmed=false;\n'
         '            if(&native_adreno_disarm_display_watch)native_adreno_disarm_display_watch();\n'
         '            if(fenceFor)native_legacy_pipe_stats[3]=native_legacy_pipe_stats[3]+1;\n'
         '        }\n'
         '        if(stagedRequest && !stagedReady) {\n'
         '            advanceStagedFence();\n'
         '            return;\n'
         '        }\n'
         '        if(!latchRequest && !stagedRequest) {\n'
         '            transferred=false;\n'
         '            kickSwapQueue();\n'
         '        }\n'
         '    }\n'
         '    void flipStagedNow() {\n'
         '        if(!stagedRequest || stagedSlot<0)return;\n'
         '        if(stagedRequest!=pendingSwapRequest()) {\n'
         '            untake(stagedRequest);\n'
         '            clearStaged();\n'
         '            transferred=false;\n'
         '            kickSwapQueue();\n'
         '            return;\n'
         '        }\n'
         '        const OriginalLegacySwapRequest *request=stagedRequest;\n'
         '        const int slot=stagedSlot;\n'
         '        const uint32_t stride=stagedStride;\n'
         '        const uint32_t planeIova=stagedPlaneIova;\n'
         '        const uint32_t sx=stagedSx,sy=stagedSy,sw=stagedSw,sh=stagedSh;\n'
         '        const uint64_t planeOffset=stagedOffset;\n'
         '        const uint64_t planeBytes=stagedBytes;\n'
         '        clearStaged();\n'
         '        tbEnsureDirectCoherent(slot,planeOffset,planeBytes);\n'
         '        native_legacy_swap_stage(1);\n'
         '        flip(planeIova,stride,sx,sy,sw,sh);directBoot=false;\n'
         '        tbCommitPendingSwap(request);\n'
         '        native_legacy_blank_power(false);\n'
         '        native_legacy_direct[0]=native_legacy_direct[0]+1;countFormat(5);\n'
         '        native_legacy_pipe_stats[1]=native_legacy_pipe_stats[1]+1;\n'
         '        stat(9);note(4,slot,request);noteFlipDelay(request);\n'
         '        shadowValid=false;pendingSlot=slot;latchRequest=request;transferred=true;\n'
         '        latchStart=mach_absolute_time();latchTimer->setTimeoutUS(150);\n'
         '        if(gopDirectPipeline)tryStageNext();\n'
         '    }\n'
         '    void advanceStagedFence() {\n'
         '        if(!stagedRequest || stagedSlot<0 || stagedReady)return;\n'
         '        if(!gpuWrote(stagedRequest,&directSlots[stagedSlot]))return;\n'
         '        stagedReady=true;\n'
         '        if(!latchRequest)flipStagedNow();\n'
         '    }\n'
         '    void tryStageNext() {\n'
         '        if(!gopDirectPipeline || !directOn || !latchRequest || stagedRequest || gpuBypass)return;\n'
         '        if(!logicalPM || !bootMapping || !primary)return;\n'
         '        const OriginalLegacySwapRequest *next=firstUntaken();\n'
         '        if(!next || !isValidated(next))return;\n'
         '        if(presentNotDue(next))return;\n'
         '        OSObject *surface=nullptr;\n'
         '        memcpy(&surface,reinterpret_cast<const unsigned char *>(next)+kRequestSurfaces,sizeof(surface));\n'
         '        if(!surface || !surface->metaCast("IOSurface"))return;\n'
         '        IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);\n'
         '        uint32_t width=0,height=0;getDisplayDimensions(&width,&height);\n'
         '        uint32_t optN[3]={0,0,0};\n'
         '        memcpy(optN,reinterpret_cast<const unsigned char *>(next)+kRequestOptions,sizeof(optN));\n'
         '        if(optN[0] || optN[1] || optN[2])return;\n'
         '        uint32_t drectN[4]={0,0,width,height};\n'
         '        memcpy(drectN,reinterpret_cast<const unsigned char *>(next)+kRequestRect1,sizeof(drectN));\n'
         '        if(drectN[0]!=0 || drectN[1]!=0 || drectN[2]!=width || drectN[3]!=height)return;\n'
         '        uint32_t srect[4]={0,0,width,height};\n'
         '        memcpy(srect,reinterpret_cast<const unsigned char *>(next)+kRequestRect0,sizeof(srect));\n'
         '        const uint32_t srcEndW=srect[0]+srect[2],srcEndH=srect[1]+srect[3];\n'
         '        const bool isScaled=(srect[0]!=0 || srect[1]!=0 || srect[2]!=width || srect[3]!=height);\n'
         '        if(isScaled && tbVigSavedCount!=4u)return;\n'
         '        const uint64_t sourceStride=native_legacy_surface_stride(surface);\n'
         '        const uint64_t sourceBaseOffset=native_legacy_surface_base_offset(surface);\n'
         '        const uint64_t allocation=native_legacy_surface_allocation(surface);\n'
         '        const uint32_t format=native_legacy_surface_format(surface),planes=native_legacy_surface_planes(surface);\n'
         '        uint64_t planeOffset=0,planeBytes=0;\n'
         '        if(!memory || !memory->metaCast("IOMemoryDescriptor") || !srect[2] || !srect[3] ||\n'
         '           !native_legacy_surface_bounds(srcEndW,srcEndH,sourceStride,allocation,memory->getLength()) ||\n'
         '           !tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,srcEndH,memory->getLength(),&planeOffset,&planeBytes) ||\n'
         '           native_legacy_surface_width(surface)<srcEndW || native_legacy_surface_height(surface)<srcEndH ||\n'
         '           !nativeBgra(format,planes))return;\n'
         '        if(!tb710fu_gop_direct_layout(sourceStride,memory->getLength()))return;\n'
         '        const int slot=directSlot(surface,memory);\n'
         '        uint32_t planeIova=0;\n'
         '        if(slot<0 || slot==shownSlot || slot==pendingSlot ||\n'
         '           !tb710fu_gop_plane_iova(directSlots[slot].iova,sourceBaseOffset,memory->getLength(),&planeIova))return;\n'
         '        noteSurface(surface,memory);\n'
         '        stagedRequest=next;stagedSlot=slot;stagedStride=uint32_t(sourceStride);\n'
         '        stagedSx=srect[0];stagedSy=srect[1];stagedSw=srect[2];stagedSh=srect[3];\n'
         '        stagedPlaneIova=planeIova;stagedOffset=planeOffset;stagedBytes=planeBytes;stagedReady=false;\n'
         '        native_legacy_pipe_stats[0]=native_legacy_pipe_stats[0]+1;\n'
         '        noteScanTaken(next,directSlots[slot].memory);\n'
         '        advanceStagedFence();\n'
         '    }\n'),
        ('    void latchTick() {\n'
         '        if(!latchRequest)return;\n'
         '        uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time()-latchStart,&ns);\n'
         '        gpuTraceEvent(GpuTraceDisplayLatch,0,traceId(latchRequest),mdp[kCtlFlush/4],ns,shownSlot,pendingSlot);\n'
         '        if(!tbDirectLatchReady() && ns<50000000ull){latchTimer->setTimeoutUS(150);return;}\n'
         '        if(ns>=50000000ull)native_legacy_direct[3]=native_legacy_direct[3]+1;\n'
         '        const uint32_t us=uint32_t(ns/1000);\n'
         '        if(us>native_legacy_direct[4])native_legacy_direct[4]=us;\n'
         '        native_legacy_direct[5]=native_legacy_direct[5]+us;\n'
         '        shownSlot=pendingSlot;pendingSlot=-1;\n'
         '        stat(10);note(5,shownSlot,latchRequest);\n'
         '        const OriginalLegacySwapRequest *request=latchRequest;latchRequest=nullptr;\n'
         '        finishTransfer(request,true);\n'
         '    }\n',
         '    void latchTick() {\n'
         '        if(!latchRequest)return;\n'
         '        const uint64_t latchNow=mach_absolute_time();\n'
         '        uint64_t ns=0;absolutetime_to_nanoseconds(latchNow-latchStart,&ns);\n'
         '        gpuTraceEvent(GpuTraceDisplayLatch,0,traceId(latchRequest),mdp[kCtlFlush/4],ns,shownSlot,pendingSlot);\n'
         '        const bool pending=!tbDirectLatchReady(), late=ns>=50000000ull;\n'
         '        // The panel can still be fetching shownSlot until both interfaces latch.\n'
         '        // Keep both slots owned and retry at a lower rate after the deadline.\n'
         '        if(pending){latchTimer->setTimeoutUS(late?8000:150);return;}\n'
         '        if(late)native_legacy_direct[3]=native_legacy_direct[3]+1;\n'
         '#if defined(NATIVE_LEGACY_MACOS) && NATIVE_LEGACY_MACOS\n'
         '        {\n'
         '            if(!late && vsyncInterval) {\n'
         '                if(tb710fu_period_observe(&periodEst,latchNow,lastConfirmedLatchAbs,vsyncInterval)) {\n'
         '                    measuredPeriod=periodEst.measured;\n'
         '                }\n'
         '                lastConfirmedLatchAbs=latchNow;\n'
         '            } else {\n'
         '                periodEst.span_count=0;\n'
         '                lastConfirmedLatchAbs=0;\n'
         '            }\n'
         '            uint64_t requested=0;\n'
         '            memcpy(&requested,reinterpret_cast<const unsigned char *>(latchRequest)+kRequestSwapInfoA,sizeof(requested));\n'
         '            const uint64_t nowCont=mach_continuous_time();\n'
         '            const uint64_t nowAbs=mach_absolute_time();\n'
         '            const uint64_t shownCont=tb710fu_continuous_time(latchNow,nowAbs,nowCont);\n'
         '            const unsigned bin=tb710fu_lag_bin(requested,shownCont,vsyncInterval);\n'
         '            __atomic_fetch_add(&native_legacy_frame_lag[bin],1u,__ATOMIC_RELAXED);\n'
         '        }\n'
         '#endif\n'
         '        const uint32_t us=uint32_t(ns/1000);\n'
         '        if(us>native_legacy_direct[4])native_legacy_direct[4]=us;\n'
         '        native_legacy_direct[5]=native_legacy_direct[5]+us;\n'
         '        shownSlot=pendingSlot;pendingSlot=-1;\n'
         '        stat(10);note(5,shownSlot,latchRequest);\n'
         '        const OriginalLegacySwapRequest *request=latchRequest;latchRequest=nullptr;\n'
         '        if(!retireSwap(request,true,latchNow))return;\n'
         '        if(stagedRequest) {\n'
         '            if(stagedReady)flipStagedNow();\n'
         '            return;\n'
         '        }\n'
         '        transferred=false;\n'
         '        timedKickDeferred=false;\n'
         '        kickSwapQueue();\n'
         '    }\n'),
        ('            if(latchRequest && latchTimer && mdp && tbDirectLatchReady()) {\n'
         '                latchTimer->cancelTimeout();\n'
         '                latchTick();\n'
         '            }\n'
         '        }\n',
         '            if(latchRequest && latchTimer && mdp && tbDirectLatchReady()) {\n'
         '                latchTimer->cancelTimeout();\n'
         '                latchTick();\n'
         '            }\n'
         '            if(timedKickDeferred){timedKickDeferred=false;kickSwapQueue();}\n'
         '        }\n'),
        ('        stopVsync();tbClearSources();\n'
         '        transferred=false;for(auto &entry: validated)entry=nullptr;gpuRequest=nullptr;gpuRetired=false;\n'
         '        directToBoot();latchRequest=nullptr;pendingSlot=-1;\n'
         '        if(fenceTimer){fenceTimer->cancelTimeout();if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(fenceTimer);OSSafeReleaseNULL(fenceTimer);}\n',
         '        stopVsync();tbClearSources();\n'
         '        disarmFenceWatch();\n'
         '        if(&native_adreno_register_display_wake)native_adreno_register_display_wake(nullptr,nullptr);\n'
         '        if(fenceWakeSource){fenceWakeSource->disable();if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(fenceWakeSource);OSSafeReleaseNULL(fenceWakeSource);}\n'
         '        clearStaged();for(auto &tk:takenSwaps)tk={};resetScanReturn();\n'
         '        tb710fu_period_reset(&periodEst);measuredPeriod=0;lastConfirmedLatchAbs=0;\n'
         '        pendingSwapTime=0;pendingSwapAbsTime=0;tbActiveSwap=nullptr;timedKickDeferred=false;\n'
         '        transferred=false;for(unsigned i=0;i<8;++i){validated[i]=nullptr;validatedAt[i]=0;validatedAtMach[i]=0;traceRequestIds[i]=0;}gpuRequest=nullptr;gpuRetired=false;\n'
         '        directToBoot();latchRequest=nullptr;pendingSlot=-1;\n'
         '        if(fenceTimer){fenceTimer->cancelTimeout();if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(fenceTimer);OSSafeReleaseNULL(fenceTimer);}\n'),
        ('        if(transferred){stat(2);return;}\n'
         '        const OriginalLegacySwapRequest *request=pendingSwapRequest();\n'
         '        if(!request || !isValidated(request)){stat(4);return;}\n',
         '        if(transferred) {\n'
         '            if(gopDirectPipeline && directOn && latchRequest && !stagedRequest) {\n'
         '                tryStageNext();\n'
         '                return;\n'
         '            }\n'
         '            stat(2);return;\n'
         '        }\n'
         '        const OriginalLegacySwapRequest *request=pendingSwapRequest();\n'
         '        if(!request || !isValidated(request)){stat(4);return;}\n'
         '        if(presentNotDue(request))return;\n'),
        ('            directToBoot();\n'
         '            if(!native_legacy_fill_pixels(',
         '            directToBoot();\n'
         '            noteScanTaken(request,scanBlankPtr());\n'
         '            if(!native_legacy_fill_pixels('),
        ('            native_legacy_transfer_observed(kIOReturnSuccess,request,blankLength);\n'
         '            finishTransfer(request);\n',
         '            native_legacy_transfer_observed(kIOReturnSuccess,request,blankLength);\n'
         '            finishTransfer(request,false,mach_absolute_time());\n'),
        ('            uint32_t planeIova=0;\n'
         '            if(slot>=0 && tb710fu_gop_plane_iova(directSlots[slot].iova,sourceBaseOffset,memory->getLength(),&planeIova)) {\n'
         '                native_legacy_swap_stage(1);\n'
         '                flip(planeIova,uint32_t(sourceStride));directBoot=false;\n'
         '                native_legacy_blank_power(false);\n'
         '                native_legacy_direct[0]=native_legacy_direct[0]+1;countFormat(5);\n'
         '                stat(9);note(4,slot,request);noteFlipDelay(request);\n'
         '                shadowValid=false;pendingSlot=slot;latchRequest=request;transferred=true;\n'
         '                latchStart=mach_absolute_time();latchTimer->setTimeoutUS(500);\n'
         '                return;\n'
         '            }\n',
         '            uint32_t planeIova=0;\n'
         '            uint64_t planeOffset=0,planeBytes=0;\n'
         '            if(slot>=0 && tb710fu_gop_plane_iova(directSlots[slot].iova,sourceBaseOffset,memory->getLength(),&planeIova) &&\n'
         '               tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,memory->getLength(),&planeOffset,&planeBytes)) {\n'
         '                tbEnsureDirectCoherent(slot,planeOffset,planeBytes);\n'
         '                noteScanTaken(request,directSlots[slot].memory);\n'
         '                native_legacy_swap_stage(1);\n'
         '                flip(planeIova,uint32_t(sourceStride));directBoot=false;\n'
         '                native_legacy_blank_power(false);\n'
         '                native_legacy_direct[0]=native_legacy_direct[0]+1;countFormat(5);\n'
         '                stat(9);note(4,slot,request);noteFlipDelay(request);\n'
         '                shadowValid=false;pendingSlot=slot;latchRequest=request;transferred=true;\n'
         '                latchStart=mach_absolute_time();latchTimer->setTimeoutUS(150);\n'
         '                if(gopDirectPipeline)tryStageNext();\n'
         '                return;\n'
         '            }\n'),
        ('        directToBoot();\n'
         '        stat(7);note(7,-1,request);\n',
         '        directToBoot();\n'
         '        noteScanTaken(request,scanBlankPtr());\n'
         '        stat(7);note(7,-1,request);\n'),
        ('            shadowValid=false;transferred=true;countFormat(9);\n'
         '            native_legacy_transfer_observed(kIOReturnSuccess,request,length);\n'
         '            finishTransfer(request);\n',
         '            shadowValid=false;transferred=true;countFormat(9);\n'
         '            native_legacy_transfer_observed(kIOReturnSuccess,request,length);\n'
         '            finishTransfer(request,false,mach_absolute_time());\n'),
        ('        transferred=true;countFormat(8);\n'
         '        native_legacy_transfer_observed(kIOReturnSuccess,request,length);\n'
         '        finishTransfer(request);\n',
         '        transferred=true;countFormat(8);\n'
         '        native_legacy_transfer_observed(kIOReturnSuccess,request,length);\n'
         '        finishTransfer(request,false,mach_absolute_time());\n'),
        ('    bool retireSwap(const OriginalLegacySwapRequest *request,bool force) {\n'
         '        unsigned retire=0,cpuPresent=0;\n'
         '        PE_parse_boot_argn("offline-legacy-retire",&retire,sizeof(retire));\n'
         '        PE_parse_boot_argn("offline-legacy-cpu-present",&cpuPresent,sizeof(cpuPresent));\n'
         '        if(!(retire==1 || cpuPresent==1 || force))return false;\n'
         '        if(!activateOnlyPendingSwap(request))return false;\n'
         '        stat(11);note(6,-1,request);\n'
         '        removeValidated(request);\n'
         '        native_legacy_parent_complete_current_swap(this);\n'
         '        native_legacy_retirement_observed(this);\n'
         '        return true;\n'
         '    }\n'
         '    // Separately gated retirement after a real scanout store, shared by copied and blank frames.\n'
         '    void finishTransfer(const OriginalLegacySwapRequest *request,bool force=false) {\n'
         '        // Only after the real copy and store barrier: select the actual pending head and let the unchanged family release it and wake\n'
         '        // waiters. This reports memory scanout completion, not a panel vblank or hardware fence.\n'
         '        if(!retireSwap(request,force))return;\n',
         '    uint64_t pendingSwapTime;\n'
         '    uint64_t pendingSwapAbsTime;\n'
         '    const OriginalLegacySwapRequest *tbActiveSwap;\n'
         '    void tbCommitPendingSwap(const OriginalLegacySwapRequest *request) {\n'
         '        if(!tbActiveSwap && activateOnlyPendingSwap(request))tbActiveSwap=request;\n'
         '    }\n'
         '    bool retireSwap(const OriginalLegacySwapRequest *request,bool force,uint64_t confirmedTime=0) {\n'
         '        unsigned retire=0,cpuPresent=0;\n'
         '        PE_parse_boot_argn("offline-legacy-retire",&retire,sizeof(retire));\n'
         '        PE_parse_boot_argn("offline-legacy-cpu-present",&cpuPresent,sizeof(cpuPresent));\n'
         '        if(!(retire==1 || cpuPresent==1 || force))return false;\n'
         '        const OriginalLegacySwapRequest *curSwap=nullptr;\n'
         '        memcpy(&curSwap,reinterpret_cast<const unsigned char *>(this)+kLegacyCurrentSwap,sizeof(curSwap));\n'
         '        if(tbActiveSwap==request && curSwap==request) {\n'
         '            tbActiveSwap=nullptr;\n'
         '        } else {\n'
         '            if(tbActiveSwap)return false;\n'
         '            if(!activateOnlyPendingSwap(request))return false;\n'
         '        }\n'
         '        scanReturnRetired(request);\n'
         '        stat(11);note(6,-1,request);\n'
         '        removeValidated(request);\n'
         '#if defined(NATIVE_LEGACY_MACOS) && NATIVE_LEGACY_MACOS\n'
         '        const uint64_t nowAbs=mach_absolute_time();\n'
         '        pendingSwapAbsTime=confirmedTime?confirmedTime:nowAbs;\n'
         '        if(confirmedTime) {\n'
         '            const uint64_t nowCont=mach_continuous_time();\n'
         '            pendingSwapTime=tb710fu_continuous_time(confirmedTime,nowAbs,nowCont);\n'
         '        } else {\n'
         '            pendingSwapTime=0;\n'
         '        }\n'
         '#else\n'
         '        pendingSwapTime=confirmedTime;\n'
         '#endif\n'
         '        native_legacy_parent_complete_current_swap(this);\n'
         '        pendingSwapTime=0;\n'
         '        pendingSwapAbsTime=0;\n'
         '        native_legacy_retirement_observed(this);\n'
         '        return true;\n'
         '    }\n'
         '    // Separately gated retirement after a real scanout store, shared by copied and blank frames.\n'
         '    void finishTransfer(const OriginalLegacySwapRequest *request,bool force=false,uint64_t confirmedTime=0) {\n'
         '        // Only after the real copy and store barrier: select the actual pending head and let the unchanged family release it and wake\n'
         '        // waiters. This reports memory scanout completion, not a panel vblank or hardware fence.\n'
         '        if(!retireSwap(request,force,confirmedTime))return;\n'),
        ('    bool cancelSwapsAfterTimeout() override {\n'
         '        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;\n'
         '        if(fenceTimer)fenceTimer->cancelTimeout();\n'
         '        fenceFor=nullptr;fenceTarget=0;fenceSince=0;fenceCaptured=false;fenceSlow=false;traceGpuComplete=false;\n'
         '        for(auto &entry: validated)entry=nullptr;\n'
         '        gpuRequest=nullptr;gpuRetired=false;transferred=false;\n',
         '    bool cancelSwapsAfterTimeout() override {\n'
         '        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;\n'
         '        disarmFenceWatch();\n'
         '        if(fenceTimer)fenceTimer->cancelTimeout();\n'
         '        if(latchTimer)latchTimer->cancelTimeout();\n'
         '        latchRequest=nullptr;pendingSlot=-1;\n'
         '        tb710fu_period_reset(&periodEst);measuredPeriod=0;lastConfirmedLatchAbs=0;\n'
         '        clearStaged();for(auto &tk:takenSwaps)tk={};resetScanReturn();\n'
         '        fenceFor=nullptr;fenceTarget=0;fenceSince=0;fenceCaptured=false;fenceSlow=false;traceGpuComplete=false;\n'
         '        for(unsigned i=0;i<8;++i){validated[i]=nullptr;validatedAt[i]=0;validatedAtMach[i]=0;traceRequestIds[i]=0;}\n'
         '        gpuRequest=nullptr;gpuRetired=false;transferred=false;pendingSwapTime=0;pendingSwapAbsTime=0;tbActiveSwap=nullptr;timedKickDeferred=false;\n'),
        ('    IOReturn collectCompletionReports(uint32_t swapID,void *,uint32_t *,uint32_t) override {\n'
         '        auto self=reinterpret_cast<unsigned char *>(this);\n'
         '        const unsigned char *swap=nullptr;memcpy(&swap,self+kLegacyCurrentSwap,sizeof(swap));\n'
         '        uint32_t dropped=0;\n'
         '        if(swap)memcpy(&dropped,swap+kRequestDropReasons,4);\n'
         '        if(!swap || dropped)return kIOReturnUnsupported;\n'
         '        SwapInfo &info=swapInfo[swapInfoWrite];\n'
         '        info={};info.swapID=swapID;\n'
         '        memcpy(&info.words[0],self+kLegacySwapInfoTime,8);\n'
         '        memcpy(&info.words[2],swap+kRequestSwapInfoA,8);\n'
         '        uint32_t second=0;memcpy(&second,swap+kRequestSwapInfoB,4);info.words[3]=second;\n'
         '        uint16_t held=0;memcpy(&held,self+kLegacySwapInfoHeld,2);\n'
         '        if(held){swapInfoWrite=(swapInfoWrite+1)%kSwapInfoRing;return kIOReturnSuccess;}\n'
         '        for(;swapInfoRead!=swapInfoWrite;swapInfoRead=(swapInfoRead+1)%kSwapInfoRing)native_legacy_swap_info_dispatch(this,&swapInfo[swapInfoRead]);\n'
         '        native_legacy_swap_info_dispatch(this,&info);\n'
         '        return kIOReturnSuccess;\n'
         '    }\n'
         '    // The client\'s async result: the mask, the swap ID and each word the mask asks for (word 1 is the time since its previous\n'
         '    // notification), as 64-bit values or, with mask bit 31, 32-bit halves; at most 12 values.\n'
         '    IOReturn doSwapInfoNotify(void *request,const void *blob) override {\n'
         '        auto r=static_cast<unsigned char *>(request);\n'
         '        auto info=static_cast<const SwapInfo *>(blob);\n'
         '        uint32_t mask=0;memcpy(&mask,r+kNotifyMask,4);\n'
         '        uint64_t last=0;memcpy(&last,r+kNotifyLastTime,8);\n'
         '        io_user_reference_t args[12]={mask,info->swapID};\n'
         '        unsigned count=2;\n'
         '        for(unsigned word=0;word<5;++word) {\n'
         '            if(!(mask>>word&1))continue;\n'
         '            const uint64_t value=word==1?info->words[0]-last:info->words[word];\n'
         '            const unsigned need=mask>>31?2:1;\n'
         '            if(count+need>12){IOLog("IOMFB Packer put: ran out of space\\n");continue;}\n'
         '            if(need==2){args[count++]=uint32_t(value);args[count++]=value>>32;}\n'
         '            else args[count++]=value;\n'
         '        }\n'
         '        memcpy(r+kNotifyLastTime,&info->words[0],8);\n'
         '        return nativeSendAsyncResult(reinterpret_cast<io_user_reference_t *>(r+kNotifyAsyncReference),kIOReturnSuccess,args,count,\n'
         '                                     kIOUserNotifyOptionCanDrop);\n'
         '    }\n'
         '    // Swap info notifications (type 3) keep their word mask in the request; the display has no other notification type.\n'
         '    IOReturn setNotifyTagMaskGated(uint32_t type,void *request,uint32_t mask) override {\n'
         '        if(type!=3)return kIOReturnBadArgument;\n'
         '        memcpy(static_cast<unsigned char *>(request)+kNotifyMask,&mask,4);return kIOReturnSuccess;\n'
         '    }\n'
         '    // No factory calibration, frame-info trace or CRC on a GOP scanout.\n'
         '    IOReturn factoryPortal(void *,task_t) override {return kIOReturnUnsupported;}\n'
         '    IOReturn executeFactoryConfigurations() override {return kIOReturnUnsupported;}\n'
         '    IOReturn setFrameInfoNotificationState(void *,bool) override {return kIOReturnSuccess;}\n',
         '    static bool legacySwapTimeEnabled() {\n'
         '        static int cached=-1;\n'
         '        if(cached<0){unsigned v=1;PE_parse_boot_argn("legacy-swap-time",&v,sizeof v);cached=(v!=0)?1:0;}\n'
         '        return cached!=0;\n'
         '    }\n'
         '    static bool legacyRelbufInfoEnabled() {\n'
         '        static int cached=-1;\n'
         '        if(cached<0){unsigned v=1;PE_parse_boot_argn("legacy-relbuf-info",&v,sizeof v);cached=(v!=0)?1:0;}\n'
         '        return cached!=0;\n'
         '    }\n'
         '    static bool legacyFrameInfoEnabled() {\n'
         '        static int cached=-1;\n'
         '        if(cached<0){unsigned v=1;PE_parse_boot_argn("legacy-frame-info",&v,sizeof v);cached=(v!=0)?1:0;}\n'
         '        return cached!=0;\n'
         '    }\n'
         '    IOReturn collectCompletionReports(uint32_t swapID,void *,uint32_t *,uint32_t) override {\n'
         '        auto self=reinterpret_cast<unsigned char *>(this);\n'
         '        const unsigned char *swap=nullptr;memcpy(&swap,self+kLegacyCurrentSwap,sizeof(swap));\n'
         '        uint32_t dropped=0;\n'
         '        if(swap)memcpy(&dropped,swap+kRequestDropReasons,4);\n'
         '        if(!swap || dropped)return kIOReturnUnsupported;\n'
         '        if(swapID && legacyRelbufInfoEnabled()) {\n'
         '            const uint64_t absTs=pendingSwapAbsTime?pendingSwapAbsTime:mach_absolute_time();\n'
         '            (void)native_legacy_relbufinfo_notify_dispatch(this,swapID,absTs,absTs);\n'
         '        }\n'
         '        SwapInfo &info=swapInfo[swapInfoWrite];\n'
         '        info={};info.swapID=swapID;\n'
         '        if(legacySwapTimeEnabled()) info.words[0]=pendingSwapTime;\n'
         '        else memcpy(&info.words[0],self+kLegacySwapInfoTime,8);\n'
         '        native_legacy_c2_stats[3]=native_legacy_c2_stats[3]+1;\n'
         '        if(info.words[0])native_legacy_c2_stats[4]=native_legacy_c2_stats[4]+1;\n'
         '        memcpy(&info.words[2],swap+kRequestSwapInfoA,8);\n'
         '        uint32_t second=0;memcpy(&second,swap+kRequestSwapInfoB,4);info.words[3]=second;\n'
         '        uint16_t held=0;memcpy(&held,self+kLegacySwapInfoHeld,2);\n'
         '        if(held) {\n'
         '            const unsigned next=(swapInfoWrite+1)%kSwapInfoRing;\n'
         '            if(next==swapInfoRead)swapInfoRead=(swapInfoRead+1)%kSwapInfoRing;\n'
         '            swapInfoWrite=next;\n'
         '            return kIOReturnSuccess;\n'
         '        }\n'
         '        for(;swapInfoRead!=swapInfoWrite;swapInfoRead=(swapInfoRead+1)%kSwapInfoRing)native_legacy_swap_info_dispatch(this,&swapInfo[swapInfoRead]);\n'
         '        native_legacy_swap_info_dispatch(this,&info);\n'
         '        return kIOReturnSuccess;\n'
         '    }\n'
         '    // The client\'s async result: the mask, the swap ID and each word the mask asks for (word 1 is the time since its previous\n'
         '    // notification), as 64-bit values or, with mask bit 31, 32-bit halves; at most 12 values.\n'
         '    IOReturn doSwapInfoNotify(void *request,const void *blob) override {\n'
         '        auto r=static_cast<unsigned char *>(request);\n'
         '        auto info=static_cast<const SwapInfo *>(blob);\n'
         '        uint32_t mask=0;memcpy(&mask,r+kNotifyMask,4);\n'
         '        uint64_t last=0;memcpy(&last,r+kNotifyLastTime,8);\n'
         '        io_user_reference_t args[12]={mask,info->swapID};\n'
         '        unsigned count=2;\n'
         '        for(unsigned word=0;word<5;++word) {\n'
         '            if(!(mask>>word&1))continue;\n'
         '            const uint64_t value=word==1?((last && info->words[0]>=last)?(info->words[0]-last):0):info->words[word];\n'
         '            const unsigned need=mask>>31?2:1;\n'
         '            if(count+need>12){IOLog("IOMFB Packer put: ran out of space\\n");continue;}\n'
         '            if(need==2){args[count++]=uint32_t(value);args[count++]=value>>32;}\n'
         '            else args[count++]=value;\n'
         '        }\n'
         '        native_legacy_c2_stats[5]=native_legacy_c2_stats[5]+1;\n'
         '        if(info->words[0]){native_legacy_c2_stats[7]=native_legacy_c2_stats[7]+1;memcpy(r+kNotifyLastTime,&info->words[0],8);}\n'
         '        const IOReturn sendErr=nativeSendAsyncResult(reinterpret_cast<io_user_reference_t *>(r+kNotifyAsyncReference),kIOReturnSuccess,args,count,\n'
         '                                                     kIOUserNotifyOptionCanDrop);\n'
         '        if(sendErr)native_legacy_c2_stats[6]=(uint32_t)sendErr;\n'
         '        return sendErr;\n'
         '    }\n'
         '    // Swap info notifications (type 3) keep their word mask in the request; the display has no other notification type.\n'
         '    IOReturn setNotifyTagMaskGated(uint32_t type,void *request,uint32_t mask) override {\n'
         '        native_legacy_c2_stats[1]=native_legacy_c2_stats[1]+1;\n'
         '        native_legacy_c2_stats[2]=((uint64_t)type<<32)|mask;\n'
         '        if(type!=3)return kIOReturnBadArgument;\n'
         '        memcpy(static_cast<unsigned char *>(request)+kNotifyMask,&mask,4);return kIOReturnSuccess;\n'
         '    }\n'
         '    // Classic OSAsyncReference64 is the only type-3 transport NativeLegacyDisplay implements;\n'
         '    // base slot 461 returns true and skips setAsyncReference64(), leaving kNotifyAsyncReference zeroed.\n'
         '    bool finfoSupportIOSharedQueue() override {return false;}\n'
         '    // No factory calibration or CRC on a GOP scanout; reset notify state on unsubscribe.\n'
         '    IOReturn factoryPortal(void *,task_t) override {return kIOReturnUnsupported;}\n'
         '    IOReturn executeFactoryConfigurations() override {return kIOReturnUnsupported;}\n'
         '    IOReturn setFrameInfoNotificationState(void *request,bool enable) override {\n'
         '        if(!enable && request) {\n'
         '            auto r=static_cast<unsigned char *>(request);\n'
         '            uint32_t zeroMask=0;uint64_t zeroTime=0;\n'
         '            memcpy(r+kNotifyMask,&zeroMask,4);\n'
         '            memcpy(r+kNotifyLastTime,&zeroTime,8);\n'
         '        }\n'
         '        return kIOReturnSuccess;\n'
         '    }\n'),
        ('    IOReturn supportedFrameInfo(uint32_t,uint32_t *count,char *key,uint32_t *mask) override {\n'
         '        if(!count || !key || !mask)return kIOReturnBadArgument;\n'
         '        *count=0;*mask=0;bzero(key,64);return kIOReturnUnsupported;\n'
         '    }\n',
         '    IOReturn supportedFrameInfo(uint32_t index,uint32_t *count,char *key,uint32_t *mask) override {\n'
         '        native_legacy_c2_stats[0]=native_legacy_c2_stats[0]+1;\n'
         '        if(!count || !key || !mask)return kIOReturnBadArgument;\n'
         '        *count=0;*mask=0;bzero(key,64);\n'
         '#if defined(NATIVE_LEGACY_MACOS) && NATIVE_LEGACY_MACOS\n'
         '        if(!legacyFrameInfoEnabled())return kIOReturnUnsupported;\n'
         '        static const char kKeys[3][24]={"Presentation_time","Presentation_delta","Requested_presentation"};\n'
         '        *count=3;\n'
         '        if(index>=3)return kIOReturnBadArgument;\n'
         '        memcpy(key,kKeys[index],sizeof(kKeys[index]));\n'
         '        return kIOReturnSuccess;\n'
         '#else\n'
         '        (void)index;\n'
         '        return kIOReturnUnsupported;\n'
         '#endif\n'
         '    }\n'),
    )
    for before, after in c2_pipeline_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp c2/pipeline patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)

    # Stage 2 scaling support: accept single-layer scaled swaps within 4x scale limits
    # (preventing boot-brick when WindowServer saves a scaled display resolution), drive
    # SM8650 VIG0..3 QSEED4 hardware scaling for <= 32 MiB surfaces, and fall back to
    # nearest-neighbor CPU scaled copy for > 32 MiB HiDPI surfaces (e.g. 3840x2400).
    scaling_patches = (
        ('                reason=3;bool rectangles=true;\n'
         '                const unsigned rectOffsets[]={kRequestRect0,kRequestRect1};\n'
         '                for(unsigned offset: rectOffsets) {\n'
         '                    uint32_t rect[4]={};memcpy(rect,bytes+offset,sizeof(rect));\n'
         '                    rectangles=rectangles && rect[0]==0 && rect[1]==0 && rect[2]==width && rect[3]==height;\n'
         '                }\n'
         '                bool options=true;for(unsigned offset=kRequestOptions;offset<=kRequestOptions+8;offset+=4)options=options && word(offset)==0;\n'
         '                if(width && height && rectangles && options && word(kRequestDims)==width && word(kRequestDims+4)==height) {\n'
         '                    reason=4;\n'
         '                    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);\n'
         '                    // A surface larger than the display (rows or lines padded to the GPU\'s alignment) is accepted: only the visible rectangle,\n'
         '                    // which the request\'s rectangles already name as the whole display, is copied.\n'
         '                    const uint32_t format=native_legacy_surface_format(surface),planes=native_legacy_surface_planes(surface);\n'
         '                    if(native_legacy_surface_width(surface)>=width && native_legacy_surface_height(surface)>=height &&\n'
         '                       nativeScanoutFormat(format,planes) &&\n'
         '                       memory && memory->metaCast("IOMemoryDescriptor") &&\n'
         '                       native_legacy_surface_bounds(width,height,native_legacy_surface_stride(surface),\n'
         '                           native_legacy_surface_allocation(surface),memory->getLength()) &&\n'
         '                       tb710fu_gop_plane_span(native_legacy_surface_base_offset(surface),\n'
         '                           native_legacy_surface_stride(surface),height,memory->getLength(),nullptr,nullptr)) {\n',
         '                reason=3;\n'
         '                uint32_t srect[4]={},drect[4]={};\n'
         '                memcpy(srect,bytes+kRequestRect0,sizeof(srect));\n'
         '                memcpy(drect,bytes+kRequestRect1,sizeof(drect));\n'
         '                const bool destOk=(drect[2]>0 && drect[3]>0 &&\n'
         '                    uint64_t(drect[0])+drect[2]<=width && uint64_t(drect[1])+drect[3]<=height);\n'
         '                const bool srcOk=(srect[2]>0 && srect[3]>0 &&\n'
         '                    uint64_t(srect[2])*4u>=width && uint64_t(srect[2])<=uint64_t(width)*4u &&\n'
         '                    uint64_t(srect[3])*4u>=height && uint64_t(srect[3])<=uint64_t(height)*4u);\n'
         '                const bool rectangles=destOk && srcOk;\n'
         '                const uint32_t opt0=word(kRequestOptions),opt1=word(kRequestOptions+4),opt2=word(kRequestOptions+8);\n'
         '                const uint32_t rotFlags=(opt0 && !opt1 && !opt2)?opt0:((!opt0 && opt1 && !opt2)?opt1:0u);\n'
         '                const bool options=(!opt0 && !opt1 && !opt2) || (rotFlags>=1u && rotFlags<=7u);\n'
         '                if(rotFlags) {\n'
         '                    static bool rotLogged=false;\n'
         '                    if(!rotLogged){rotLogged=true;printf("TB710FU GopDisplay: rotated swap opt=(%x,%x,%x) srect=(%u,%u,%u,%u) drect=(%u,%u,%u,%u) dims=(%u,%u) surf=%llux%llu\\n",\n'
         '                        opt0,opt1,opt2,srect[0],srect[1],srect[2],srect[3],drect[0],drect[1],drect[2],drect[3],\n'
         '                        word(kRequestDims),word(kRequestDims+4),(unsigned long long)native_legacy_surface_width(surface),(unsigned long long)native_legacy_surface_height(surface));}\n'
         '                }\n'
         '                if(width && height && rectangles && options && word(kRequestDims)==width && word(kRequestDims+4)==height) {\n'
         '                    reason=4;\n'
         '                    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);\n'
         '                    const uint64_t srcEndW=uint64_t(srect[0])+srect[2],srcEndH=uint64_t(srect[1])+srect[3];\n'
         '                    const uint32_t format=native_legacy_surface_format(surface),planes=native_legacy_surface_planes(surface);\n'
         '                    if(srcEndW<=0x10000u && srcEndH<=0x10000u &&\n'
         '                       native_legacy_surface_width(surface)>=srcEndW && native_legacy_surface_height(surface)>=srcEndH &&\n'
         '                       nativeScanoutFormat(format,planes) &&\n'
         '                       memory && memory->metaCast("IOMemoryDescriptor") &&\n'
         '                       native_legacy_surface_bounds(uint32_t(srcEndW),uint32_t(srcEndH),native_legacy_surface_stride(surface),\n'
         '                           native_legacy_surface_allocation(surface),memory->getLength()) &&\n'
         '                       tb710fu_gop_plane_span(native_legacy_surface_base_offset(surface),\n'
         '                           native_legacy_surface_stride(surface),uint32_t(srcEndH),memory->getLength(),nullptr,nullptr)) {\n'),
        ('        uint64_t sourceStride=native_legacy_surface_stride(surface);\n'
         '        uint64_t sourceBaseOffset=native_legacy_surface_base_offset(surface);\n'
         '        uint64_t allocation=native_legacy_surface_allocation(surface);\n'
         '        if(!memory || !memory->metaCast("IOMemoryDescriptor") || !native_legacy_surface_bounds(width,height,sourceStride,allocation,memory->getLength()) ||\n'
         '           !tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,memory->getLength(),nullptr,nullptr) ||\n'
         '           native_legacy_surface_width(surface)<width || native_legacy_surface_height(surface)<height ||\n',
         '        uint32_t srect[4]={0,0,width,height},drect[4]={0,0,width,height};\n'
         '        memcpy(srect,reinterpret_cast<const unsigned char *>(request)+kRequestRect0,sizeof(srect));\n'
         '        memcpy(drect,reinterpret_cast<const unsigned char *>(request)+kRequestRect1,sizeof(drect));\n'
         '        uint32_t optW[3]={0,0,0};\n'
         '        memcpy(optW,reinterpret_cast<const unsigned char *>(request)+kRequestOptions,sizeof(optW));\n'
         '        const uint32_t rotFlags=(optW[0] && !optW[1] && !optW[2])?optW[0]:((!optW[0] && optW[1] && !optW[2])?optW[1]:0u);\n'
         '        const uint32_t srcEndW=srect[0]+srect[2],srcEndH=srect[1]+srect[3];\n'
         '        const bool isSubDest=(drect[0]!=0 || drect[1]!=0 || drect[2]!=width || drect[3]!=height);\n'
         '        const bool isScaled=(srect[0]!=0 || srect[1]!=0 || srect[2]!=width || srect[3]!=height);\n'
         '        uint64_t sourceStride=native_legacy_surface_stride(surface);\n'
         '        uint64_t sourceBaseOffset=native_legacy_surface_base_offset(surface);\n'
         '        uint64_t allocation=native_legacy_surface_allocation(surface);\n'
         '        if(!memory || !memory->metaCast("IOMemoryDescriptor") || !srect[2] || !srect[3] ||\n'
         '           !native_legacy_surface_bounds(srcEndW,srcEndH,sourceStride,allocation,memory->getLength()) ||\n'
         '           !tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,srcEndH,memory->getLength(),nullptr,nullptr) ||\n'
         '           native_legacy_surface_width(surface)<srcEndW || native_legacy_surface_height(surface)<srcEndH ||\n'),
        ('        const bool directScanout=directOn && !half && !gpuBypass && !latchRequest;\n',
         '        const bool directScanout=directOn && !half && !gpuBypass && !latchRequest && !rotFlags && !isSubDest &&\n'
         '            tb710fu_gop_direct_layout(sourceStride,memory->getLength()) &&\n'
         '            (!isScaled || tbVigSavedCount==4u);\n'),
        ('            if(slot>=0 && tb710fu_gop_plane_iova(directSlots[slot].iova,sourceBaseOffset,memory->getLength(),&planeIova) &&\n'
         '               tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,memory->getLength(),&planeOffset,&planeBytes)) {\n'
         '                tbEnsureDirectCoherent(slot,planeOffset,planeBytes);\n'
         '                noteScanTaken(request,directSlots[slot].memory);\n'
         '                native_legacy_swap_stage(1);\n'
         '                flip(planeIova,uint32_t(sourceStride));directBoot=false;\n',
         '            if(slot>=0 && tb710fu_gop_plane_iova(directSlots[slot].iova,sourceBaseOffset,memory->getLength(),&planeIova) &&\n'
         '               tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,srcEndH,memory->getLength(),&planeOffset,&planeBytes)) {\n'
         '                tbEnsureDirectCoherent(slot,planeOffset,planeBytes);\n'
         '                noteScanTaken(request,directSlots[slot].memory);\n'
         '                native_legacy_swap_stage(1);\n'
         '                flip(planeIova,uint32_t(sourceStride),srect[0],srect[1],srect[2],srect[3]);directBoot=false;\n'
         '                tbCommitPendingSwap(request);\n'),
        ('        if(!gpuBypass && native_legacy_gpu_offer(this,memory,sourceStride,width,height,half?halfOfferFormat():NGP_BGRX8888)) {\n',
         '        if(!gpuBypass && !isScaled && !rotFlags && !isSubDest && native_legacy_gpu_offer(this,memory,sourceStride,width,height,half?halfOfferFormat():NGP_BGRX8888)) {\n'),
        ('        if(!tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,height,source->getLength(),&sourceOffset,&sourceBytes) ||\n',
         '        if(!tb710fu_gop_plane_span(sourceBaseOffset,sourceStride,srcEndH,source->getLength(),&sourceOffset,&sourceBytes) ||\n'),
        ('        if(!native_legacy_copy_layout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),\n'
         '            bootMapping->getLength(),video.v_rowBytes,sourcePixels,\n'
         '            sourceBytes,sourceStride,width,height)) {\n'
         '            native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '        }\n'
         '        if(!native_legacy_prepare_scanout()) {\n'
         '            native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;\n'
         '        }\n',
         '        if(!isScaled && !rotFlags && !isSubDest) w201ds_display_rot_flags = 0;\n'
         '        if(!isScaled && !rotFlags && !isSubDest && !native_legacy_copy_layout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),\n'
         '            bootMapping->getLength(),video.v_rowBytes,sourcePixels,\n'
         '            sourceBytes,sourceStride,width,height)) {\n'
         '            native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '        }\n'
         '        if(!native_legacy_prepare_scanout()) {\n'
         '            native_legacy_transfer_observed(kIOReturnNotReady,request,0);return;\n'
         '        }\n'
         '        if(isSubDest && !rotFlags) {\n'
         '            if(!directBoot && mdp){flip(tbDirectBootIova,tbDirectBootStride);directBoot=true;shownSlot=-1;}\n'
         '            flush_dcache64((addr64_t)sourcePixels,(unsigned)sourceBytes,false);\n'
         '            uint64_t copyStart;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyStart));\n'
         '            if(!native_legacy_copy_dstrect_scanout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),\n'
         '                bootMapping->getLength(),video.v_rowBytes,width,height,sourcePixels,sourceBytes,sourceStride,srect,drect)) {\n'
         '                native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '            }\n'
         '            __asm__ volatile("dsb sy" ::: "memory");\n'
         '            native_legacy_blank_power(false);\n'
         '            {uint64_t copyEnd;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyEnd));native_legacy_copy_timing_observed(copyEnd-copyStart,length);}\n'
         '            shadowValid=false;transferred=true;countFormat(8);\n'
         '            native_legacy_transfer_observed(kIOReturnSuccess,request,length);\n'
         '            finishTransfer(request,false,mach_absolute_time());\n'
         '            return;\n'
         '        }\n'
         '        if(rotFlags) {\n'
         '            if(!directBoot && mdp){flip(tbDirectBootIova,tbDirectBootStride);directBoot=true;shownSlot=-1;}\n'
         '            flush_dcache64((addr64_t)sourcePixels,(unsigned)sourceBytes,false);\n'
         '            uint64_t copyStart;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyStart));\n'
         '            if(!native_legacy_copy_rotated_scanout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),\n'
         '                bootMapping->getLength(),video.v_rowBytes,sourcePixels,sourceBytes,sourceStride,\n'
         '                width,height,srect[0],srect[1],srect[2],srect[3],rotFlags)) {\n'
         '                native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '            }\n'
         '            __asm__ volatile("dsb sy" ::: "memory");\n'
         '            native_legacy_blank_power(false);\n'
         '            {uint64_t copyEnd;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyEnd));native_legacy_copy_timing_observed(copyEnd-copyStart,length);}\n'
         '            shadowValid=false;transferred=true;countFormat(8);\n'
         '            native_legacy_transfer_observed(kIOReturnSuccess,request,length);\n'
         '            finishTransfer(request,false,mach_absolute_time());\n'
         '            return;\n'
         '        }\n'
         '        if(isScaled) {\n'
         '            flush_dcache64((addr64_t)sourcePixels,(unsigned)sourceBytes,false);\n'
         '            uint64_t copyStart;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyStart));\n'
         '            if(!native_legacy_copy_scaled_scanout(reinterpret_cast<volatile void *>(bootMapping->getVirtualAddress()),\n'
         '                bootMapping->getLength(),video.v_rowBytes,sourcePixels,sourceBytes,sourceStride,\n'
         '                width,height,srect[0],srect[1],srect[2],srect[3])) {\n'
         '                native_legacy_transfer_observed(kIOReturnBadArgument,request,0);return;\n'
         '            }\n'
         '            __asm__ volatile("dsb sy" ::: "memory");\n'
         '            native_legacy_blank_power(false);\n'
         '            {uint64_t copyEnd;__asm__ volatile("isb\\n\\tmrs %0, cntpct_el0":"=r"(copyEnd));native_legacy_copy_timing_observed(copyEnd-copyStart,length);}\n'
         '            shadowValid=false;transferred=true;countFormat(8);\n'
         '            native_legacy_transfer_observed(kIOReturnSuccess,request,length);\n'
         '            finishTransfer(request,false,mach_absolute_time());\n'
         '            return;\n'
         '        }\n'),
    )
    for before, after in scaling_patches:
        if text.count(before) != 1:
            raise SystemExit('NativeLegacyDisplay.cpp scaling patch anchor changed: ' + before.split('\n')[0])
        text = text.replace(before, after, 1)
    return text


def main():
    device = Path(os.environ['UNIXNU_DEVICE']).resolve()
    tree = Path.cwd().resolve()
    catalog = tree / 'components.toml'
    if not catalog.is_symlink():
        raise SystemExit('Expected the fixed framework catalog link in the resolved tree')
    framework = catalog.resolve().parent
    output = tree / 'build/w201ds-gop-display'
    output.mkdir(parents=True, exist_ok=True)
    archive = output / 'libW201dsGopDisplay.a'
    archive.unlink(missing_ok=True)

    pinned_sha = 'b0d812d578efa2acb005b66f73168891719af09a'
    gop_dir = output / 'gop-src-pinned'
    if not (gop_dir / DISPLAY_SOURCE).is_file() or revision(gop_dir) != pinned_sha:
        if gop_dir.exists():
            import shutil
            shutil.rmtree(gop_dir)
        subprocess.run(['git', 'init', str(gop_dir)], check=True)
        subprocess.run(['git', '-C', str(gop_dir), 'remote', 'add', 'origin', 'https://github.com/UniXNU/GopFramebuffer.git'], check=True)
        subprocess.run(['git', '-C', str(gop_dir), 'fetch', '--depth', '1', 'origin', pinned_sha], check=True)
        subprocess.run(['git', '-C', str(gop_dir), 'checkout', '--detach', 'FETCH_HEAD'], check=True)
    expected_gop = revision(gop_dir)
    print(f'W201DS GopDisplay: using pinned GopFramebuffer @ {expected_gop}')

    records = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp_record_path = records / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    if not cpp_record_path.is_file():
        raise SystemExit(f'Missing compile record: {cpp_record_path}')
    cpp_record = json.loads(cpp_record_path.read_text().strip().rstrip(','))

    adapter = helper('tb710fu_gop_adapter', device / 'scripts/build-w201ds-compile-adapter.py')
    target = helper('tb710fu_gop_target', framework / 'scripts/kernel_target.py')
    abi_check = helper('tb710fu_gop_abi', device / 'scripts/check-gop-display-abi.py')

    fixture_path = device / 'scripts' / FIXTURE
    abi = json.loads(fixture_path.read_text())
    if abi['kernelcache_sha256'] != 'd1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9':
        raise SystemExit('Fixture is not the pinned 26C5035r kernelcache')
    report = abi_check.check_fixture(abi)

    generate_abi_header(output / 'OriginalLegacyFramebufferABI.h', abi)
    gen_display = output / DISPLAY_SOURCE
    gen_display.write_text(transform_display(gop_dir / DISPLAY_SOURCE))

    includes = [output, gop_dir, device / 'package', tree / '.cache/xnu-work/osfmk',
                tree / '.cache/xnu-work/libkern']
    objects = []
    for path, extra_flags in ((gen_display, ['-DNATIVE_LEGACY_MACOS=1']),):
        obj = output / (path.stem + '.o')
        command = adapter.compile_command(cpp_record, path, obj, includes, extra_flags)
        command = ['--target=arm64e-apple-ios27.0' if v.startswith('--target=') else v for v in command]
        result = subprocess.run(command, cwd=cpp_record['directory'], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (output / (path.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(f'{path.name}:\n{result.stdout[-8000:]}')
        target.check_object(obj.read_bytes(), path.name)
        if path.name == DISPLAY_SOURCE:
            init = '__GLOBAL__sub_I_' + path.name
            late = obj.with_suffix('.late.o')
            defer_constructor(obj, late, init)
            target.check_object(late.read_bytes(), path.name + ' deferred')
            undef = subprocess.check_output(['xcrun', 'nm', '-u', str(late)], text=True)
            bad = [line for line in undef.splitlines()
                   if 'IOMobileFramebuffer' in line or 'IOAV' in line or 'IOAVElement' in line]
            if bad:
                raise SystemExit('Unexpected undefined IOMobileFramebuffer symbols:\n' + '\n'.join(bad))
            obj = late
        objects.append(obj)

    # Audit the compiled vtable slot by slot before the bootstrap is compiled: the
    # owned set and the IOService slot indices come from what clang actually emitted.
    data = objects[0].read_bytes()
    sections, symbols = object_layout(data)
    count = len(abi['slots'])
    entries = object_vtable(data, sections, symbols, '__ZTV19NativeLegacyDisplay', count)
    if any(entry is None for entry in entries):
        raise SystemExit('Owned vtable is not an exact authenticated-pointer array of 483 entries')
    diversities = [int(diversity, 16) for _, diversity in abi['slots']]
    owned, guards, ioservice, failures = [], [], {}, []
    ioservice_diversity = {}
    owned_labels = {abi['names'][name][0] if name in abi['names'] else name for name in abi['methods']}
    for index, (symbol, discriminator) in enumerate(entries):
        label = demangled_label(symbol)
        if index < abi['base_slots']:
            if label in IOSERVICE_SLOTS:
                # pl43 owned these six IOService slots without checking them. The
                # runtime re-signs their entries with tb710fu_gop_slot_diversity[index]
                # because every call site builds its PAC modifier from that slot
                # address and that 16-bit discriminator; if clang emitted anything
                # else for the override, the very first virtual call through
                # IOService (start/registerService/retain path) traps on the tablet.
                if label in ioservice:
                    raise SystemExit(f'IOService::{label} appears at slots '
                                     f'{ioservice[label]} and {index}')
                if not diversities[index]:
                    raise SystemExit(f'IOService::{label} slot {index}: fixture has no diversity')
                if discriminator != diversities[index]:
                    failures.append(
                        f'IOService::{label} slot {index}: compiled diversity '
                        f'{discriminator:#x} != fixture {diversities[index]:#x}')
                ioservice[label] = index
                ioservice_diversity[label] = diversities[index]
            continue
        if discriminator != diversities[index] and index not in REBOUND_SLOTS:
            failures.append(f'slot {index}: diversity {discriminator:#x} != {diversities[index]:#x}')
        if label is not None and label in owned_labels:
            owned.append(index)
        else:
            guards.append(index)
    if failures:
        raise SystemExit('\n'.join(failures[:8]))
    expected_owned = set(abi['methods'].values())
    if set(owned) != expected_owned:
        raise SystemExit(f'Owned slots {sorted(owned)} differ from the classified methods {sorted(expected_owned)}')
    if len(set(owned) | set(guards)) != count - abi['base_slots']:
        raise SystemExit('Legacy slot coverage is not exact')
    for name in IOSERVICE_SLOTS:
        if name not in ioservice:
            raise SystemExit(f'IOService::{name} slot was not located in the owned vtable')

    generate_traits(output / 'GopDisplayTraits.h', abi, sorted(owned), ioservice)
    # libTb710fuA750.a is force-loaded into the same kernel and defines the real
    # native_adreno_fences()/native_adreno_fences_detail().  GopDisplaySupport.cpp
    # guards its fallback stubs on XNU_TB710FU_A750, so the A750 side has to say
    # so here; without it both archives carry a strong definition and the silent
    # "first archive wins" resolution left the display reading a stub that always
    # returns false (gpu8/direct/flips stuck at 0, every frame on the CPU copy).
    a750_flags = []
    for source in (device / 'package/GopDisplayStart.cpp', device / 'package/GopDisplaySupport.cpp', output / 'GopDisplayTraits.cpp'):
        obj = output / (source.stem + '.o')
        command = adapter.compile_command(cpp_record, source, obj, includes, a750_flags)
        command = ['--target=arm64e-apple-ios27.0' if v.startswith('--target=') else v for v in command]
        result = subprocess.run(command, cwd=cpp_record['directory'], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (output / (source.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(f'{source.name}:\n{result.stdout[-8000:]}')
        target.check_object(obj.read_bytes(), source.name)
        objects.append(obj)

    # No definition and no reference to any original class symbol may survive.
    undefined = subprocess.check_output(['xcrun', 'nm', '-gU', *map(str, objects)], text=True)
    for original in ('IOMobileFramebufferLegacy', 'IOMobileFramebuffer', 'IOAVElement',
                     'native_legacy_surface_create', 'native_legacy_surface_allocate'):
        if original in undefined:
            raise SystemExit(f'Archive references an original family symbol: {original}')
    defined = subprocess.check_output(['xcrun', 'nm', '-g', '-U', '-n', *map(str, objects)], text=True)
    for symbol in ('__ZTV19NativeLegacyDisplay', '__ZN19NativeLegacyDisplay10gMetaClassE',
                   'native_tb710fu_legacy_parent', 'native_tb710fu_gop_display_start'):
        if defined.count(symbol) != 1:
            raise SystemExit(f'{symbol} is not defined exactly once in the archive')

    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objects)], check=True)
    digest = sha(archive)
    (output / 'build-report.json').write_text(json.dumps({
        'archive': str(archive),
        'archive_sha256': digest,
        'layout_header_sha256': sha(device / 'package/GopDisplayLayout.h'),
        'timing_header_sha256': sha(device / 'package/GopDisplayTiming.h'),
        'gop_revision': expected_gop,
        'fixture_sha256': report.get('fixture_sha256', sha(fixture_path)),
        'instance_size': report.get('instance_size', abi['instance_size']),
        'slot_count': report.get('slot_count', len(abi['slots'])),
        'diversity_sha256': report.get('diversity', ''),
        'owned_slots': sorted(owned),
        'guard_slots': len(guards),
        'ioservice_slots': ioservice,
        'ioservice_diversity': {name: f'{value:#06x}'
                                for name, value in sorted(ioservice_diversity.items())},
        'rebound_slots': list(REBOUND_SLOTS),
        'surface_accessors': report.get('surface_accessors', {}),
        'objects_sha256': {o.name: sha(o) for o in objects},
    }, indent=2) + '\n')

    link_target = records / 'mach.development.bcm2837.unstripped.noctf'
    stamp = records / '.w201ds-gop-display-link-input.json'
    stamp_text = json.dumps({'archive_sha256': digest}, indent=2) + '\n'
    prev = stamp.read_text() if stamp.is_file() else ''
    if prev != stamp_text:
        link_target.unlink(missing_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', dir=records, prefix=stamp.name + '.', delete=False) as tf:
            tmp = Path(tf.name)
            tf.write(stamp_text)
        os.replace(tmp, stamp)
        print(f'TB710FU GopFramebuffer archive changed: invalidated {link_target}')
    print(f'TB710FU GopFramebuffer archive passed: {archive} ({digest[:12]})')


if __name__ == '__main__':
    main()
