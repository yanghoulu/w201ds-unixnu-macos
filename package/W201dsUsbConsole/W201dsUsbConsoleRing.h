// SPDX-License-Identifier: BSD-2-Clause-Patent
// Lock-safe console ring, adapted from UniXNU-tb710fu's CdcLogRing.
#ifndef W201DS_USB_CONSOLE_RING_H
#define W201DS_USB_CONSOLE_RING_H

#include <stddef.h>
#include <stdint.h>

struct w201ds_usb_console_ring {
    uint8_t *storage;
    size_t capacity;
    uint64_t read_index;
    uint64_t write_index;
    uint64_t dropped_bytes;
    uint32_t lock;
};

void w201ds_usb_console_ring_init(struct w201ds_usb_console_ring *ring,
                               uint8_t *storage, size_t capacity);
size_t w201ds_usb_console_ring_append(struct w201ds_usb_console_ring *ring,
                                   const uint8_t *bytes, size_t length);
size_t w201ds_usb_console_ring_append_overwrite(struct w201ds_usb_console_ring *ring,
                                             const uint8_t *bytes, size_t length);
size_t w201ds_usb_console_ring_copy(struct w201ds_usb_console_ring *ring,
                                 uint8_t *out, size_t capacity);
int w201ds_usb_console_ring_consume(struct w201ds_usb_console_ring *ring,
                                 size_t length);
/* Span copy/commit pair for a consumer that hands the bytes to something slower
 * than this ring. copy_span reports where the copied span ends, and commit
 * advances the read end to exactly that position.  The plain copy()/consume()
 * pair cannot express this: a drop-oldest producer moves read_index while the
 * copy is in flight, so consume(length) then sees fewer pending bytes than were
 * sent and refuses forever.  commit() is monotonic and never fails, so one
 * abandoned span can never wedge the consumer. */
size_t w201ds_usb_console_ring_copy_span(struct w201ds_usb_console_ring *ring,
                                      uint8_t *out, size_t capacity,
                                      uint64_t *end_index);
void w201ds_usb_console_ring_commit(struct w201ds_usb_console_ring *ring,
                                 uint64_t end_index);
size_t w201ds_usb_console_ring_pending(struct w201ds_usb_console_ring *ring);
uint64_t w201ds_usb_console_ring_dropped(struct w201ds_usb_console_ring *ring);

#endif
