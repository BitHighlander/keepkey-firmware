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
  sent++;
  return length;
}
bool usb_reset_pending() { return reset_pending; }
#define getSysTime() now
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
