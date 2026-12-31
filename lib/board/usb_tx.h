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

static void usb_wait(volatile uint32_t* reg, uint32_t mask, uint32_t value) {
  const uint32_t start = getSysTime();
  while ((*reg & mask) != value && getSysTime() - start < 3) {
  }
}

/* Drops the packet waiting in an IN endpoint: NAK, disable, flush (RM0033, "IN
 * endpoint disable"). No wait may hang. A packet the host collects meanwhile
 * has already disabled the endpoint and left nothing to flush. EPENA is written
 * as 0, which has no effect: writing back a 1 could arm the endpoint again. The
 * driver leaves EPDISD set from its own disables, so it is cleared before the
 * wait. If the core does not finish, the packet stays and the next one is
 * refused. */
static void usb_cancel_in(uint8_t ep) {
  const uint8_t n = ep & 0x7f;
  volatile uint32_t* const ctl = &OTG_FS_DIEPCTL(n);
  *ctl = (*ctl & ~OTG_DIEPCTL0_EPENA) | OTG_DIEPCTL0_SNAK;
  usb_wait(&OTG_FS_DIEPINT(n), OTG_DIEPINTX_INEPNE, OTG_DIEPINTX_INEPNE);
  if (*ctl & OTG_DIEPCTL0_EPENA) {
    OTG_FS_DIEPINT(n) = OTG_DIEPINTX_EPDISD;
    *ctl =
        (*ctl & ~OTG_DIEPCTL0_EPENA) | OTG_DIEPCTL0_SNAK | OTG_DIEPCTL0_EPDIS;
    usb_wait(&OTG_FS_DIEPINT(n), OTG_DIEPINTX_EPDISD, OTG_DIEPINTX_EPDISD);
    if (*ctl & OTG_DIEPCTL0_EPENA) return;
  }
  if (!(OTG_FS_DIEPTSIZ(n) & OTG_DIEPSIZ0_PKTCNT)) return;
  usb_wait(&OTG_FS_GRSTCTL, OTG_GRSTCTL_AHBIDL, OTG_GRSTCTL_AHBIDL);
  if (!(OTG_FS_GRSTCTL & OTG_GRSTCTL_AHBIDL)) return;
  OTG_FS_GRSTCTL = ((uint32_t)n << 6) | OTG_GRSTCTL_TXFFLSH;
  usb_wait(&OTG_FS_GRSTCTL, OTG_GRSTCTL_TXFFLSH, 0);
  if (OTG_FS_GRSTCTL & OTG_GRSTCTL_TXFFLSH) return;
  OTG_FS_DIEPTSIZ(n) = 0;
}

/* One packet of a reply. When the host stopped reading, the packet before it is
 * still queued and would corrupt the next reply, so it is dropped. A bus reset
 * clears the endpoints itself. A last packet nobody reads is only dropped when
 * a later reply times out behind it. Security-key frames stay: they name their
 * channel, so a host skips a stale one. */
static bool usb_write_reply(uint8_t ep, const void* packet, uint32_t start) {
  if (usb_write_packet(ep, packet, start, USB_REPLY_TIMEOUT)) return true;
  if (!usb_reset_pending()) usb_cancel_in(ep);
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
