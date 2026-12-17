/* Hardware transmit, shared verbatim with the native USB-driver test. */

/* Ticks of getSysTime(), about 0.9 ms each. Desktop gives up on a reply after
 * five seconds. The OS reads a security key as soon as an application opens
 * it. */
#define USB_REPLY_TIMEOUT 5000
#define USB_U2F_TIMEOUT 500

/* A host can stop reading at any time. Everything else waits behind this
 * loop: the next request, a bus reset and the auto-lock. Give up on the
 * packet instead. One packet may stay queued in the endpoint, and the host
 * reads it as a stale frame when it returns. */
static bool usb_write_packet(uint8_t ep, const void* packet, uint32_t timeout) {
  const uint32_t start = getSysTime();
  while (usbd_ep_write_packet(usbd_dev, ep, packet, 64) == 0) {
    if (usb_reset_pending() || getSysTime() - start >= timeout) return false;
  }
  return true;
}

/* A reply can have over 100 frames. Wait for an absent reader once, then try
 * each frame once until the reader is back. */
static void usb_write_u2f(const void* packet) {
  u2f_reader_absent = !usb_write_packet(
      ENDPOINT_ADDRESS_U2F_IN, packet, u2f_reader_absent ? 0 : USB_U2F_TIMEOUT);
}
