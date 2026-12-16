// SPDX-License-Identifier: BSD-2-Clause-Patent
// Placeholder for the e5 userspace GPU probe image. The original generated
// image is not present in the public e5 source tree and is only needed by the
// e5-specific user-probe self-test. W201DS bring-up does not enable that test;
// keep a one-byte blob so the e5 driver source stays self-contained.
static const uint8_t e5GpuUserProbeImage[] = { 0 };
