/* Hardware transmit, shared verbatim with the native USB-driver test. */

/* Ticks of getSysTime(), about 0.9 ms each. Desktop gives up on a reply after
 * five seconds. The OS reads a security key as soon as an application opens
 * it. */
#define USB_REPLY_TIMEOUT 5000
#define USB_U2F_TIMEOUT 500

/* A stalled host blocks the next request, bus reset and auto-lock. All
 * packets of a reply spend the same budget, even across tick wrap. Zero
 * permits one nonblocking attempt for an absent security-key reader. */
static bool usb_write_packet(uint8_t ep, const void* packet, uint32_t start,
                             uint32_t timeout) {
  do {
    if (usb_reset_pending() || (timeout && getSysTime() - start >= timeout))
      return false;
    if (usbd_ep_write_packet(usbd_dev, ep, packet, USB_SEGMENT_SIZE))
      return true;
  } while (timeout);
  return false;
}

/* U2FHID emits a complete reply synchronously. Continuations share the
 * initial frame's deadline. Subsequent keepalives can probe a lost reader
 * once without stalling the button loop. */
static bool usb_write_u2f(const U2FHID_FRAME* packet) {
  static uint32_t start;
  if (FRAME_TYPE(*packet) == TYPE_INIT) start = getSysTime();
  u2f_reader_absent =
      !usb_write_packet(ENDPOINT_ADDRESS_U2F_IN, packet, start,
                        u2f_reader_absent ? 0 : USB_U2F_TIMEOUT);
  return !u2f_reader_absent;
}
