// SPDX-License-Identifier: BSD-2-Clause-Patent
// macOS 27 does not use the iPadOS 17 IOAcceleratorES/OSKextLoadKextWithIdentifier
// Metal discovery path. Metal publication for W201DS will be implemented in the
// macOS-specific bridge later; keep the e5 driver's call site linkable and inert
// for the first kernel-side bring-up.
namespace E5MetalDiscovery {
static void publish(IOService *) {}
}
