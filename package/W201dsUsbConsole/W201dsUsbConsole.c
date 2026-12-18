// SPDX-License-Identifier: BSD-2-Clause-Patent
// W201DS MUSB CDC ACM debug log console.
//
// The W201DS has a Unisoc MUSB controller in the AON domain at 0x64A00000
// (DT: /soc/aon/usb@a00000 + /soc/aon/hsphy@300000).  Reuse the CDC transport
// and platform init from UniXNU-e5, whose UMS9621/UMP9620 USB path is the same
// IP family, and combine it with the lock-safe console ring from
// UniXNU-tb710fu.  The console tap writes every kernel console byte into a
// 64 KiB ring even after graphics acquisition sets disableConsoleOutput, so
// WindowServer / loginwindow failures remain visible on the host.
//
// Enabled only with `w201ds-usb-console=1`; otherwise the startup hook returns
// without touching MUSB, PMIC or Type-C state and the normal boot is unchanged.

#include <kern/misc_protos.h>
#include <kern/clock.h>
#include <kern/sched.h>
#include <kern/thread.h>
#include <kern/sched_prim.h>
#include <kern/startup.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <vm/pmap.h>
#include <vm/vm_kern.h>
#include <IOKit/IOLib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "W201dsUsbConsoleRing.h"

#define E5_USB_NATIVE 1
#define E5_USB_PRODUCT "W201DS XNU log"
#define E5_USB_SERIAL "W201DS0001"
#include "E5UsbCdc.h"

// Register windows used by the E5 MUSB platform initialisation.  The W201DS
// DTB has the same AON / PMU / ANALOG / ADI mappings and the MUSB at
// 0x64A00000; keep the sizes generous enough for the channel table at +0x1C00.
static struct {
	UINTN physical;
	UINTN bytes;
	vm_offset_t virtual;
} gUsbMaps[] = {
	{ 0x64A00000, 0x2000, 0 },
	{ 0x64900000, 0x1000, 0 },
	{ 0x64910000, 0x3000, 0 },
	{ 0x64300000, 0x1000, 0 },
	{ 0x64400000, 0x30000, 0 },
};

static UINT64 gUsbFrequency;

static UINT64
w201ds_usb_ticks(void)
{
	UINT64 value;
	__asm__ volatile ("mrs %0, cntvct_el0" : "=r" (value));
	return value;
}

static UINTN
w201ds_usb_address(UINTN address)
{
	for (UINTN i = 0; i < sizeof(gUsbMaps) / sizeof(gUsbMaps[0]); i++) {
		if (address >= gUsbMaps[i].physical &&
		    address - gUsbMaps[i].physical < gUsbMaps[i].bytes) {
			return gUsbMaps[i].virtual + address - gUsbMaps[i].physical;
		}
	}
	__builtin_trap();
}

static UINT8 MmioRead8(UINTN address) { return *(volatile UINT8 *)w201ds_usb_address(address); }
static UINT16 MmioRead16(UINTN address) { return *(volatile UINT16 *)w201ds_usb_address(address); }
static UINT32 MmioRead32(UINTN address) { return *(volatile UINT32 *)w201ds_usb_address(address); }
static void MmioWrite8(UINTN address, UINT8 value) { *(volatile UINT8 *)w201ds_usb_address(address) = value; }
static void MmioWrite16(UINTN address, UINT16 value) { *(volatile UINT16 *)w201ds_usb_address(address) = value; }
static void MmioWrite32(UINTN address, UINT32 value) { *(volatile UINT32 *)w201ds_usb_address(address) = value; }
static void MmioOr32(UINTN address, UINT32 value) { MmioWrite32(address, MmioRead32(address) | value); }
static void MmioAnd32(UINTN address, UINT32 value) { MmioWrite32(address, MmioRead32(address) & value); }
static void MmioAndThenOr32(UINTN address, UINT32 mask, UINT32 value)
{
	MmioWrite32(address, (MmioRead32(address) & mask) | value);
}

static void
MicroSecondDelay(UINTN microseconds)
{
	UINT64 start = w201ds_usb_ticks();
	UINT64 delta = (gUsbFrequency * microseconds + 999999) / 1000000;
	while (w201ds_usb_ticks() - start < delta) {
		__asm__ volatile ("yield");
	}
}

UINT8 E5UsbRead8(UINTN Register) { return MmioRead8(E5_USB_BASE + Register); }
UINT16 E5UsbRead16(UINTN Register) { return MmioRead16(E5_USB_BASE + Register); }
void E5UsbWrite8(UINTN Register, UINT8 Value) { MmioWrite8(E5_USB_BASE + Register, Value); }
void E5UsbWrite16(UINTN Register, UINT16 Value) { MmioWrite16(E5_USB_BASE + Register, Value); }

// The E5 CDC transport and UMP9620 PHY init use the helpers above.  They are
// included into this translation unit so every helper remains static.
#include "E5UsbCdc.c"
#include "E5UsbPlatform.c"

// Console log ring.  The ring is written from early boot/panic context and
// drained by the CDC worker after VM and scheduler startup.
#define W201DS_USB_LOG_CAPACITY (64u * 1024u)
static uint8_t gLogStorage[W201DS_USB_LOG_CAPACITY] __attribute__((aligned(64)));
static struct w201ds_usb_console_ring gLog = {
	.storage = gLogStorage,
	.capacity = sizeof(gLogStorage),
};

// Called by the console taps in serial_console.c / pe_kprintf.c.  Keep this
// lock-safe and allocation-free: it runs before VM init and after panic.
void
w201ds_usb_console_putc(char c)
{
	uint8_t bytes[2];

	if (c == '\r') {
		return;
	}
	if (c == '\n') {
		bytes[0] = '\r';
		bytes[1] = '\n';
		(void)w201ds_usb_console_ring_append_overwrite(&gLog, bytes, 2);
		return;
	}
	bytes[0] = (uint8_t)c;
	(void)w201ds_usb_console_ring_append_overwrite(&gLog, bytes, 1);
}

static E5_USB_CDC gCdc;
static uint64_t gPendingEnd;
static uint32_t gPendingLength;
static bool gNeedZlp;
static uint32_t gEpoch;
static uint64_t gBytesSent;
static bool gNoDtr;

static void
w201ds_usb_console_service(void)
{
	uint8_t packet[E5_USB_PACKET];
	uint64_t end = 0;
	size_t length;

	E5UsbCdcPoll(&gCdc);
	if (gNoDtr && gCdc.Configuration) {
		// The W201DS Windows rdavcom driver opens the port with
		// CdcControlLineState=0 and does not deliver CDC SET_CONTROL_LINE_STATE.
		// Enabling the driver's CdcControlLineState breaks the rdavcom port open.
		// Treat a configured device as DTR-ready in this diagnostic mode.
		gCdc.ControlLines |= 1U;
	}

	if (!gCdc.Configuration) {
		gPendingLength = 0;
		gNeedZlp = false;
		return;
	}
	if (gCdc.Epoch != gEpoch) {
		gEpoch = gCdc.Epoch;
		gPendingLength = 0;
		gNeedZlp = false;
	}
	if (gCdc.TxCompleted) {
		gCdc.TxCompleted = FALSE;
		if (gPendingLength != 0) {
			w201ds_usb_console_ring_commit(&gLog, gPendingEnd);
			gBytesSent += gPendingLength;
			gNeedZlp = (gPendingLength == E5_USB_PACKET);
			gPendingLength = 0;
		} else {
			// Completion of the zero-length packet.
			gNeedZlp = false;
		}
	}
	if (gCdc.TxPending) {
		return;
	}
	if (!(gCdc.ControlLines & 1)) {
		// The host has not asserted DTR yet; leave the ring intact.
		return;
	}
	if (gNeedZlp) {
		if (E5UsbCdcSend(&gCdc, NULL, 0)) {
			gNeedZlp = false;
		}
		return;
	}
	length = w201ds_usb_console_ring_copy_span(&gLog, packet, sizeof(packet), &end);
	if (length != 0 && E5UsbCdcSend(&gCdc, packet, length)) {
		gPendingEnd = end;
		gPendingLength = (uint32_t)length;
	}
}

static void __attribute__((noreturn))
w201ds_usb_console_worker(void *argument, wait_result_t result)
{
	uint64_t lastHeartbeat = w201ds_usb_ticks();

	(void)argument;
	(void)result;

	for (;;) {
		w201ds_usb_console_service();

		if (w201ds_usb_ticks() - lastHeartbeat >= gUsbFrequency * 5) {
			lastHeartbeat = w201ds_usb_ticks();
			uint32_t heartbeat = 0;
			if (PE_parse_boot_argn("w201ds-usb-heartbeat", &heartbeat, sizeof(heartbeat)) && heartbeat) {
				printf("W201DS USB console: cfg=%u dtr=%u tx=%u sent=%llu drop=%llu pending=%llu resets=%u setups=%u nodtr=%u\n",
				    (unsigned)gCdc.Configuration,
				    (unsigned)(gCdc.ControlLines & 1),
				    (unsigned)gCdc.TxPending,
				    (unsigned long long)gBytesSent,
				    (unsigned long long)w201ds_usb_console_ring_dropped(&gLog),
				    (unsigned long long)w201ds_usb_console_ring_pending(&gLog),
				    (unsigned)gCdc.Resets,
				    (unsigned)gCdc.Setups,
				    (unsigned)(gNoDtr ? 1 : 0));
			}
		}

		assert_wait_timeout((event_t)&gCdc, THREAD_UNINT, 1, 1000000);
		thread_block(THREAD_CONTINUE_NULL);
	}
}

static bool
w201ds_usb_console_init(void)
{
	uint32_t enabled = 0;
	uint32_t no_dtr = 0;

	if (!PE_parse_boot_argn("w201ds-usb-console", &enabled, sizeof(enabled)) || !enabled) {
		return false;
	}

	gNoDtr = PE_parse_boot_argn("w201ds-usb-console-nodtr", &no_dtr, sizeof(no_dtr)) && no_dtr;

	__asm__ volatile ("mrs %0, cntfrq_el0" : "=r" (gUsbFrequency));
	if (!gUsbFrequency) {
		printf("W201DS USB console: cntfrq_el0 is zero\n");
		return false;
	}

	for (size_t i = 0; i < sizeof(gUsbMaps) / sizeof(gUsbMaps[0]); i++) {
		gUsbMaps[i].virtual = ml_io_map(gUsbMaps[i].physical, gUsbMaps[i].bytes);
		if (!gUsbMaps[i].virtual) {
			printf("W201DS USB console: MMIO map failed for 0x%llx\n",
			    (unsigned long long)gUsbMaps[i].physical);
			return false;
		}
	}

	if (E5UsbPlatformInit() != EFI_SUCCESS) {
		printf("W201DS USB console: UMP9620 USB platform init failed\n");
		return false;
	}

	E5UsbCdcInit(&gCdc);
	if (gNoDtr) {
		printf("W201DS USB console: MUSB CDC ready (VID 0525 PID a4a7), DTR gate bypassed\n");
	} else {
		printf("W201DS USB console: MUSB CDC ready (VID 0525 PID a4a7)\n");
	}
	return true;
}

static void
w201ds_usb_console_start(const void *argument)
{
	thread_t thread;

	(void)argument;

	if (!w201ds_usb_console_init()) {
		return;
	}

	if (kernel_thread_start_priority(w201ds_usb_console_worker, NULL, MAXPRI_KERNEL, &thread) == KERN_SUCCESS) {
		thread_set_thread_name(thread, "w201ds_usb_log");
		thread_deallocate(thread);
	} else {
		printf("W201DS USB console: worker thread start failed\n");
	}
}

STARTUP_ARG(THREAD_CALL, STARTUP_RANK_LAST, w201ds_usb_console_start, NULL);
