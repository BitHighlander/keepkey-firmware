#include "gtest/gtest.h"
#include <cstring>
#include <cstdint>
#include <cstddef>

extern "C" {
#include "keepkey/board/usb.h"
#include "trezor/crypto/memzero.h"
}

namespace {
int read_result;
int deliveries;
int rejections;
int endpoint;
uint8_t* read_buffer;
usb_rx_callback_t user_rx_callback;
usb_rx_callback_t user_debug_rx_callback;
usb_u2f_rx_callback_t user_u2f_rx_callback;
char tiny;
bool u2f_reader_absent;

int usbd_ep_read_packet(usbd_device*, uint8_t ep, void* buf, uint16_t length) {
  endpoint = ep;
  read_buffer = static_cast<uint8_t*>(buf);
  EXPECT_EQ(64, length);
  // Dirty the entire buffer, including bytes outside a short read. The
  // callback must scrub retained bytes on every return path.
  std::memset(buf, 0xa5, length);
  return read_result;
}
void msg_reject_short_tiny_packet() { ++rejections; }
#define CONFIDENTIAL
#define debugLog(L, B, T) ((void)0)
#define ENDPOINT_ADDRESS_MAIN_OUT 0x01
#include "../../lib/board/usb_rx_callbacks.h"
#undef ENDPOINT_ADDRESS_MAIN_OUT
#undef debugLog
#undef CONFIDENTIAL

void receive(const void* buf, size_t length) {
  ++deliveries;
  EXPECT_EQ(64u, length);
  EXPECT_EQ(0xa5, static_cast<const uint8_t*>(buf)[63]);
}

void check_callback(void (*callback)(usbd_device*, uint8_t), int expected_ep) {
  user_rx_callback = user_debug_rx_callback = receive;
  for (int result : {-1, 0, 1, 12, 63, 64}) {
    SCOPED_TRACE(result);
    read_result = result;
    deliveries = rejections = 0;
    callback(nullptr, 0xff);  // callbacks must use their registered endpoint
    EXPECT_EQ(expected_ep, endpoint);
    EXPECT_EQ(result == 64 ? 1 : 0, deliveries);
    EXPECT_EQ(result > 0 && result < 64 ? 1 : 0, rejections);
    for (size_t i = 0; i < 64; ++i) EXPECT_EQ(0, read_buffer[i]);
  }
  user_rx_callback = user_debug_rx_callback = nullptr;
  read_result = 64;
  deliveries = 0;
  callback(nullptr, 0xff);
  EXPECT_EQ(0, deliveries);
  for (size_t i = 0; i < 64; ++i) EXPECT_EQ(0, read_buffer[i]);
}
}  // namespace

TEST(USBCallbacks, MainShortCompleteEmptyErrorAndScrubbing) {
  check_callback(main_rx_callback, 0x01);
}
TEST(USBCallbacks, DebugShortCompleteEmptyErrorAndScrubbing) {
  check_callback(debug_rx_callback, 0x02);
}

namespace {
usbd_device* usbd_dev;
uint32_t now;
int busy, sent;
bool reset_pending;
bool reset_on_attempt;
int calls;  // attempts in the current test

// Enough of the OTG_FS IN endpoint registers for a cancel. The core reacts
// when the driver looks at the clock.
#define OTG_DIEPCTL0_EPENA (1u << 31)
#define OTG_DIEPCTL0_EPDIS (1u << 30)
#define OTG_DIEPCTL0_SNAK (1u << 27)
#define OTG_DIEPINTX_INEPNE (1u << 6)
#define OTG_DIEPINTX_EPDISD (1u << 1)
#define OTG_GRSTCTL_AHBIDL (1u << 31)
#define OTG_GRSTCTL_TXFFLSH (1u << 5)
#define OTG_DIEPSIZ0_PKTCNT (1u << 19)
enum Core {
  ABSENT,
  WORKING,
  DEAD,
  COLLECTS_LATE,
  NEVER_DISABLES,
  NEVER_FLUSHES,
  NEVER_IDLE
};
Core core = ABSENT;
// Writing a 1 clears the flag, as in the core.
struct Flags {
  uint32_t bits;
  void operator=(uint32_t v) { bits &= ~v; }
  volatile uint32_t* operator&() { return &bits; }
};
Flags diepint[4];
uint32_t diepctl[4], dieptsiz[4], grstctl;
bool enabled[4];
int disabling[4];  // clock reads a disable still takes
int fifo[4], flushes;
#define OTG_FS_DIEPCTL(n) diepctl[n]
#define OTG_FS_DIEPINT(n) diepint[n]
#define OTG_FS_DIEPTSIZ(n) dieptsiz[n]
#define OTG_FS_GRSTCTL grstctl
uint32_t clock_read() {
  if (core == ABSENT) return now;
  now++;
  if (core == DEAD) {  // nothing answers, and a written 0 disarms nothing
    for (int n = 1; n < 4; ++n)
      diepctl[n] = enabled[n] ? OTG_DIEPCTL0_EPENA : 0;
    return now;
  }
  if (core == NEVER_FLUSHES && (grstctl & OTG_GRSTCTL_TXFFLSH)) return now;
  if (grstctl & OTG_GRSTCTL_TXFFLSH) {
    const int n = (grstctl >> 6) & 0x1f;
    EXPECT_FALSE(enabled[n]) << "flushed an armed endpoint";
    fifo[n] = 0;
    flushes++;
  }
  for (int n = 1; n < 4; ++n) {
    EXPECT_FALSE((diepctl[n] & OTG_DIEPCTL0_SNAK) &&
                 (diepctl[n] & OTG_DIEPCTL0_EPENA) && !enabled[n])
        << "a collected packet armed the endpoint again";
    if (diepctl[n] & OTG_DIEPCTL0_SNAK) {
      diepint[n].bits |= OTG_DIEPINTX_INEPNE;
      if (core == COLLECTS_LATE && enabled[n]) {
        enabled[n] = false;
        fifo[n] = 0;
        dieptsiz[n] = 0;
      }
    }
    if (diepctl[n] & OTG_DIEPCTL0_EPDIS) {
      EXPECT_TRUE(diepint[n].bits & OTG_DIEPINTX_INEPNE);
      EXPECT_TRUE(enabled[n]);
      disabling[n] = core == NEVER_DISABLES ? 0 : 2;
    }
    if (disabling[n] && !--disabling[n]) {
      enabled[n] = false;
      diepint[n].bits |= OTG_DIEPINTX_EPDISD;
    }
    diepctl[n] = enabled[n] ? OTG_DIEPCTL0_EPENA : 0;
  }
  grstctl = core == NEVER_IDLE ? 0 : OTG_GRSTCTL_AHBIDL;
  return now;
}
// Each attempt takes one tick, so a wait is measured in attempts.
uint16_t usbd_ep_write_packet(usbd_device*, uint8_t ep, const void*,
                              uint16_t length) {
  if (++calls > 1000000) {
    ADD_FAILURE() << "the transmit loop has no limit";
    abort();
  }
  endpoint = ep;
  EXPECT_EQ(64, length);
  now++;
  if (reset_on_attempt) reset_pending = true;
  if (busy > 0 && busy--) return 0;
  if (core != ABSENT) {
    const int n = ep & 0x7f;
    if (dieptsiz[n] & OTG_DIEPSIZ0_PKTCNT)
      return 0;  // as the libopencm3 driver does
    EXPECT_EQ(0, fifo[n]) << "a new packet follows a stale one";
    dieptsiz[n] = OTG_DIEPSIZ0_PKTCNT | length;
    diepctl[n] = OTG_DIEPCTL0_EPENA;
    diepint[n].bits &= ~OTG_DIEPINTX_INEPNE;  // all the driver clears
    enabled[n] = true;
    fifo[n]++;
  }
  sent++;
  return length;
}
bool usb_reset_pending() { return reset_pending; }
#define getSysTime() clock_read()
#include "../../lib/board/usb_tx.h"
#undef getSysTime
}  // namespace

// The attempt limit catches an unbounded wait within one test, not the sum
// over a repeated run.
class USBTransmit : public ::testing::Test {
 protected:
  void SetUp() override { calls = 0; }
};

TEST_F(USBTransmit, AbsentReaderCannotHoldTheDevice) {
  uint8_t packet[64] = {0};
  for (uint32_t start : {0u, UINT32_MAX - 100}) {  // also across clock wrap
    now = start;
    sent = busy = 0;
    EXPECT_TRUE(usb_write_packet(ENDPOINT_ADDRESS_IN, packet, start,
                                 USB_REPLY_TIMEOUT));
    busy = 4000;  // slow reader
    EXPECT_TRUE(usb_write_packet(ENDPOINT_ADDRESS_IN, packet, start,
                                 USB_REPLY_TIMEOUT));
    EXPECT_EQ(2, sent);
    EXPECT_EQ(0x81, endpoint);
    busy = INT32_MAX;
    now = start;
    EXPECT_FALSE(usb_write_packet(ENDPOINT_ADDRESS_IN, packet, start,
                                  USB_REPLY_TIMEOUT));
    EXPECT_EQ(USB_REPLY_TIMEOUT, now - start);
    EXPECT_EQ(2, sent);
  }
}

TEST_F(USBTransmit, ReplyDeadlineSpansPackets) {
  uint8_t packet[USB_SEGMENT_SIZE] = {};
  for (uint8_t ep : {ENDPOINT_ADDRESS_IN, ENDPOINT_ADDRESS_DEBUG_IN}) {
    for (uint32_t start : {0u, UINT32_MAX - 100u}) {
      now = start;
      sent = 0;
      for (int i = 0; i < 3; ++i) {
        busy = 4000;
        if (!usb_write_packet(ep, packet, start, USB_REPLY_TIMEOUT)) break;
      }
      EXPECT_EQ(USB_REPLY_TIMEOUT, now - start);
      EXPECT_EQ(1, sent);
      busy = 0;
      EXPECT_FALSE(usb_write_packet(ep, packet, start, USB_REPLY_TIMEOUT));
      EXPECT_EQ(1, sent);
    }
  }
}

TEST_F(USBTransmit, ATimedOutReplyLeavesNoStalePacket) {
  uint8_t packet[USB_SEGMENT_SIZE] = {};
  for (uint8_t ep : {ENDPOINT_ADDRESS_IN, ENDPOINT_ADDRESS_DEBUG_IN}) {
    for (Core kind : {WORKING, COLLECTS_LATE, DEAD, NEVER_DISABLES,
                      NEVER_FLUSHES, NEVER_IDLE}) {
      SCOPED_TRACE(kind);
      const int n = ep & 0x7f;
      memset(diepctl, 0, sizeof(diepctl));
      for (auto& flags : diepint) flags.bits = 0;
      memset(dieptsiz, 0, sizeof(dieptsiz));
      memset(disabling, 0, sizeof(disabling));
      diepint[n].bits = OTG_DIEPINTX_EPDISD;  // left by the driver's reset
      memset(enabled, 0, sizeof(enabled));
      memset(fifo, 0, sizeof(fifo));
      grstctl = kind == NEVER_IDLE ? 0 : OTG_GRSTCTL_AHBIDL;
      core = kind;
      now = sent = busy = flushes = calls = 0;
      EXPECT_TRUE(usb_write_reply(ENDPOINT_ADDRESS_U2F_IN, packet, now));
      EXPECT_TRUE(usb_write_reply(ep, packet, now));
      const uint32_t start = now;
      EXPECT_FALSE(usb_write_reply(ep, packet, start));  // nobody reads
      EXPECT_LT(now - start, USB_REPLY_TIMEOUT + 40u);
      EXPECT_EQ(1, fifo[3]);  // the other endpoint keeps its packet
      if (kind == DEAD || kind == NEVER_DISABLES || kind == NEVER_FLUSHES ||
          kind == NEVER_IDLE) {
        // Not finished: nothing is flushed under it or queued behind it.
        EXPECT_EQ(0, flushes);
        EXPECT_FALSE(usb_write_reply(ep, packet, now));
        EXPECT_EQ(1, fifo[n]);
        continue;
      }
      EXPECT_EQ(0u, dieptsiz[n]);
      EXPECT_EQ(0, fifo[n]);
      const int flushed = kind == COLLECTS_LATE ? 0 : 1;  // nothing left
      EXPECT_EQ(flushed, flushes);
      const uint32_t next = now;
      EXPECT_TRUE(
          usb_write_reply(ep, packet, next));  // the next reply is clean
      EXPECT_LT(now - next, 5u);
      EXPECT_EQ(3, sent);

      reset_pending = true;  // the reset clears the endpoints, not a cancel
      EXPECT_FALSE(usb_write_reply(ep, packet, now));
      EXPECT_EQ(flushed, flushes);
      reset_pending = false;
    }
  }
  core = ABSENT;
}

TEST_F(USBTransmit, CancellingACollectedPacketArmsNothing) {
  memset(diepctl, 0, sizeof(diepctl));
  for (auto& flags : diepint) flags.bits = 0;
  memset(enabled, 0, sizeof(enabled));
  grstctl = OTG_GRSTCTL_AHBIDL;
  core = WORKING;
  // Read as armed, but collected before the write: clock_read() fails if the
  // write carries EPENA back.
  diepctl[ENDPOINT_ADDRESS_IN & 0x7f] = OTG_DIEPCTL0_EPENA;
  usb_cancel_in(ENDPOINT_ADDRESS_IN);
  EXPECT_FALSE(enabled[ENDPOINT_ADDRESS_IN & 0x7f]);
  core = ABSENT;
}

TEST_F(USBTransmit, BusResetEndsTheWait) {
  uint8_t packet[USB_SEGMENT_SIZE] = {};
  now = sent = 0;
  reset_pending = true;
  for (int delay : {0, INT32_MAX}) {
    busy = delay;
    EXPECT_FALSE(
        usb_write_packet(ENDPOINT_ADDRESS_IN, packet, now, USB_REPLY_TIMEOUT));
    EXPECT_FALSE(usb_write_packet(ENDPOINT_ADDRESS_U2F_IN, packet, now, 0));
    EXPECT_EQ(0u, now);
    EXPECT_EQ(0, sent);
  }
  reset_pending = false;
  reset_on_attempt = true;
  busy = 1;
  EXPECT_FALSE(
      usb_write_packet(ENDPOINT_ADDRESS_IN, packet, now, USB_REPLY_TIMEOUT));
  EXPECT_EQ(1u, now);
  EXPECT_EQ(0, sent);
  reset_on_attempt = reset_pending = false;
}

TEST_F(USBTransmit, AbsentSecurityKeyReaderWaitsOncePerReply) {
  U2FHID_FRAME packet = {};
  packet.init.cmd = U2FHID_KEEPALIVE;
  now = sent = 0;
  busy = INT32_MAX;
  u2f_reader_absent = false;
  EXPECT_FALSE(usb_write_u2f(&packet));
  EXPECT_EQ(USB_U2F_TIMEOUT, now);
  EXPECT_FALSE(usb_write_u2f(&packet));
  EXPECT_EQ(0x83, endpoint);
  EXPECT_EQ(USB_U2F_TIMEOUT + 1u, now);
  EXPECT_EQ(0, sent);

  // A new request means the reader is back, before it collects the old frame.
  read_result = 64;
  user_u2f_rx_callback = nullptr;
  u2f_rx_callback(nullptr, 0);
  busy = 10;
  EXPECT_TRUE(usb_write_u2f(&packet));
  EXPECT_EQ(1, sent);
}

TEST_F(USBTransmit, SecurityKeyContinuationsShareDeadline) {
  U2FHID_FRAME packet = {};
  packet.init.cmd = U2FHID_PING;
  const uint32_t start = UINT32_MAX - 100;
  now = start;
  sent = 0;
  u2f_reader_absent = false;
  busy = USB_U2F_TIMEOUT - 2;
  EXPECT_TRUE(usb_write_u2f(&packet));
  packet.cont.seq = 0;
  busy = 1;
  EXPECT_FALSE(usb_write_u2f(&packet));
  EXPECT_EQ(1, sent);
  EXPECT_EQ(USB_U2F_TIMEOUT, now - start);
  u2f_reader_absent = false;
}
