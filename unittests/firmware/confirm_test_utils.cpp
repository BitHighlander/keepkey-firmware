extern "C" {
#include "keepkey/board/messages.h"
#include "keepkey/board/usb.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/pin_sm.h"
#include "keepkey/firmware/dice_input.h"
#include "messages.pb.h"
#include "pb_decode.h"

int kkconfirm_receive_socket(void);
void kk_test_fail_next_write(void);
}

#include "gtest/gtest.h"
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <stdlib.h>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

// The board bootstrap lives in test_board.cpp and runs at most once per
// binary: a second kk_board_init()/timer_init() relinks the already-linked
// runnables[] and the queue walk in post_periodic() never returns.
#include "test_board.h"

/*
 * confirm() auto-accept driver for unit tests.
 *
 * In the emulator/unittest build (always DEBUG_LINK), confirm_helper()
 * busy-polls the emulator's UDP "usb" port for tiny messages and returns
 * once it has seen a ButtonAck plus a DebugLinkDecision. Each confirm screen
 * consumes exactly one pair. The trailing rejection sentinel makes an
 * under-budgeted test fail quickly instead of hanging until CI timeout.
 *
 * This source is unconditional because both full and bitcoin-only suites now
 * exercise security disclosures through confirm_bytes().
 */

static std::function<void()> poll_hook;
static std::function<void(MessageType, const void*)> message_hook;
void kk_test_set_poll_hook(std::function<void()> hook) { poll_hook = hook; }
void kk_test_poll(void) {
  if (poll_hook) poll_hook();
}
void kk_test_set_message_hook(
    std::function<void(MessageType, const void*)> hook) {
  message_hook = hook;
}
static int pending_screens, pending_yes;
static bool kkconfirm_sendDecision(bool accept);
extern "C" void emulator_message_written(MessageType id, const void* msg) {
  if (id == MessageType_MessageType_ButtonRequest && pending_screens) {
    EXPECT_TRUE(kkconfirm_sendDecision(pending_yes > 0));
    --pending_screens;
    if (pending_yes > 0) --pending_yes;
  }
  if (message_hook) message_hook(id, msg);
}

static bool capture_screens;
static std::vector<std::string> captured_titles;
std::vector<std::string> kkconfirm_capture_titles(void) {
  return captured_titles;
}
static std::vector<std::string> captured_screens;
extern "C" void emulator_confirm_screen(const char* title, const char* body) {
  if (capture_screens) {
    captured_screens.emplace_back(body ? body : "");
    captured_titles.emplace_back(title ? title : "");
  }
}
void kkconfirm_capture_start(void) {
  captured_screens.clear();
  captured_titles.clear();
  capture_screens = true;
}
// Titles of the last capture, in screen order.
std::vector<std::string> kkconfirm_captured_titles(void) {
  return captured_titles;
}
std::vector<std::string> kkconfirm_capture_finish(void) {
  capture_screens = false;
  return std::move(captured_screens);
}

static int kkconfirm_fd = -1;

// The emulator's main "usb" port: KEEPKEY_UDP_PORT when set, as
// emulatorSocketInit() reads it, else 11044. A hard-coded 11044 sent every
// answer to whatever else held that port while the emulator under test
// listened elsewhere, and the confirm under test then waited forever.
uint16_t kkconfirm_main_port(void) {
  const char* env_port = getenv("KEEPKEY_UDP_PORT");
  if (env_port) {
    int p = atoi(env_port);
    if (p > 0 && p < 65535) return (uint16_t)p;
  }
  return 11044;
}

static bool kkconfirm_send(const void* data, size_t len) {
  if (kkconfirm_fd < 0) {
    kkconfirm_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    const int receive_buffer = 4 * 1024 * 1024;
    if (kkconfirm_fd >= 0)
      (void)setsockopt(kkconfirm_fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer,
                       sizeof(receive_buffer));
  }
  if (kkconfirm_fd < 0) return false;

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(kkconfirm_main_port());
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return sendto(kkconfirm_fd, data, len, 0, (struct sockaddr*)&addr,
                sizeof(addr)) == (ssize_t)len;
}

bool kkconfirm_sendTiny(uint16_t msgId, const uint8_t* payload, uint8_t len) {
  uint8_t frame[64] = {0};
  frame[0] = '?';
  frame[1] = '#';
  frame[2] = '#';
  frame[3] = msgId >> 8;
  frame[4] = msgId & 0xff;
  frame[8] = len;  // bytes 5..7 are the high bits of the big-endian size
  if (len) memcpy(&frame[9], payload, len);

  return kkconfirm_send(frame, sizeof(frame));
}

/* One ButtonAck + one DebugLinkDecision, i.e. what a single screen eats. */
#define KKCONFIRM_MSGS_PER_SCREEN 2

static bool kkconfirm_sendDecision(bool accept) {
  const uint8_t decision[] = {0x08, static_cast<uint8_t>(accept)};
  return kkconfirm_sendTiny(MessageType_MessageType_ButtonAck, nullptr, 0) &&
         kkconfirm_sendTiny(MessageType_MessageType_DebugLinkDecision, decision,
                            sizeof(decision));
}

static void kkconfirm_discardResponses() {
  uint8_t frame[64];
  while (kkconfirm_fd >= 0 &&
         recv(kkconfirm_fd, frame, sizeof(frame), MSG_DONTWAIT) > 0) {
  }
}

bool kkconfirm_answerButtonRequest(bool accept) {
  // The write hook runs before the current request reaches the client. Drain
  // prior output so a long exchange does not fill the client's queue either.
  kkconfirm_discardResponses();
  return kkconfirm_sendDecision(accept);
}

static bool kkconfirm_pollTiny() {
  uint8_t buf[MSG_TINY_BFR_SZ];
  // The C reader's empty value (0xffff) is outside the C++ enum range.
  volatile uint16_t id = (uint16_t)check_for_tiny_msg(buf);
  return id != MSG_TINY_TYPE_ERROR;
}

#define KKCONFIRM_DRAIN_GRACE_US 200000
// Loopback delivery is asynchronous: a frame sent earlier may still be in
// flight when the socket reads empty. Queue a marker behind everything sent so
// far on the same socket, then let the real tiny-message reader consume each
// earlier frame until the marker arrives. Only this driver reads the emulator
// socket meanwhile. Removing the marker here keeps it out of the decoder and
// leaves host replies intact. Returns the frames consumed, or -1.
//
// Each marker carries a sequence number. A marker left queued by an earlier
// call that timed out is consumed without decoding and does not end this
// call, so this call's own marker never reaches the tiny-message decoder.
static const char kkconfirm_marker_tag[] = "kkconfirm-end";
static uint32_t kkconfirm_marker_seq;
struct KkconfirmMarker {
  char tag[sizeof(kkconfirm_marker_tag)];
  uint32_t seq;
};

static bool kkconfirm_sendMarker(uint32_t seq) {
  KkconfirmMarker marker = {};
  memcpy(marker.tag, kkconfirm_marker_tag, sizeof(marker.tag));
  marker.seq = seq;
  return kkconfirm_send(&marker, sizeof(marker));
}

static int kkconfirm_consumeThroughMarker(void) {
  const uint32_t seq = ++kkconfirm_marker_seq;
  if (!kkconfirm_sendMarker(seq)) {
    ADD_FAILURE() << "Could not send confirmation queue marker";
    return -1;
  }
  const int fd = kkconfirm_receive_socket();
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::microseconds(KKCONFIRM_DRAIN_GRACE_US);
  int n = 0;
  while (std::chrono::steady_clock::now() < deadline) {
    KkconfirmMarker head[2];
    const ssize_t size = recv(fd, head, sizeof(head), MSG_PEEK | MSG_DONTWAIT);
    if (size < 0) {
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        ADD_FAILURE() << "Could not inspect confirmation queue";
        return -1;
      }
      pollfd ready = {fd, POLLIN, 0};
      poll(&ready, 1, 10);
      continue;
    }
    if (size == sizeof(KkconfirmMarker) &&
        memcmp(head[0].tag, kkconfirm_marker_tag, sizeof(head[0].tag)) == 0) {
      if (recv(fd, head, sizeof(head), MSG_DONTWAIT) != size) {
        ADD_FAILURE() << "Could not consume confirmation queue marker";
        return -1;
      }
      if (head[0].seq != seq) continue;  // an earlier call's marker
      // As before, finish with an empty poll to clear the last tiny ID and
      // service the debug endpoint.
      while (kkconfirm_pollTiny()) ++n;
      return n;
    }
    if (kkconfirm_pollTiny()) ++n;
  }
  ADD_FAILURE() << "Timed out waiting for confirmation queue marker";
  return -1;
}

static bool kkconfirm_preload_impl(int nYes, int nNo, bool sentinel) {
  static bool initialized = false, bound = false;
  if (!initialized) {
    // A failed readiness check is retried by the next preload. The ports
    // stay bound: binding them again would end the process.
    if (!bound) {
      kk_test_board_init();  // canvas + runnable queues for confirm's draw path
      fsm_init();            // registers the usb rx callback + message maps
      usbInit("");           // binds the emulator UDP ports
      bound = true;
    }
    // Direct handler tests have no incoming request to set the reply peer.
    // Wait for loopback delivery before the empty-queue poll consumes the
    // handshake. Otherwise the first ButtonRequest can precede its peer.
    static const char ping[] = "PINGPING";
    if (!kkconfirm_send(ping, sizeof(ping) - 1)) return false;
    pollfd ready = {kkconfirm_receive_socket(), POLLIN, 0};
    if (poll(&ready, 1, KKCONFIRM_DRAIN_GRACE_US / 1000) <= 0 ||
        !(ready.revents & POLLIN))
      return false;
    // Finish both directions of the handshake. Otherwise a late PONGPONG
    // can be the first frame read by a test expecting a firmware reply.
    if (kkconfirm_pollTiny()) return false;
    ready = {kkconfirm_fd, POLLIN, 0};
    char pong[9];
    if (poll(&ready, 1, KKCONFIRM_DRAIN_GRACE_US / 1000) <= 0 ||
        !(ready.revents & POLLIN) ||
        recv(kkconfirm_fd, pong, sizeof(pong), MSG_DONTWAIT) != 8 ||
        memcmp(pong, "PONGPONG", 8) != 0)
      return false;
    initialized = true;
  }

  // Start from a known-empty queue so a failed preceding test cannot lend its
  // decisions to the next one. Polling until the socket reads empty is not
  // enough: a decision still in flight on loopback (a test that left its
  // rejection sentinel queued) arrives after the poll and answers the next
  // screen.
  if (kkconfirm_consumeThroughMarker() < 0) return false;
  // The same client socket receives ButtonRequests and terminal responses.
  // Discard earlier output so response assertions cannot pass on stale data.
  kkconfirm_discardResponses();

  const int screens = nYes + nNo + (sentinel ? 1 : 0);
  // For long reviews queue one pair, then replenish on each ButtonRequest.
  // Keep one ahead so even the rejection sentinel arrives before the wait.
  pending_screens = screens > 32 ? screens - 1 : 0;
  pending_yes = nYes - 1;
  for (int i = 0; i < screens - pending_screens; i++) {
    if (!kkconfirm_sendDecision(i < nYes)) return false;
  }
  return true;
}

bool kkconfirm_preload(int nYes, int nNo) {
  return kkconfirm_preload_impl(nYes, nNo, true);
}

/* For a flow whose confirmations are followed by a wait that rejects any
 * foreign acknowledgement (the PIN prompt): the trailing sentinel pair would
 * reach that wait and cancel it as an unexpected message. The caller must end
 * the flow itself (for example with kkconfirm_sendCancel()), because an
 * under-budgeted test now blocks instead of failing fast. */
bool kkconfirm_preload_no_sentinel(int nYes, int nNo) {
  return kkconfirm_preload_impl(nYes, nNo, false);
}

// The unit-test poll hook runs before the nonblocking UDP read. Wait for
// the expected packet without consuming it, so a simulated deadline tests
// the same poll as the input, even on a busy loopback interface.
bool kkconfirm_waitForTiny(uint16_t id) {
  const int fd = kkconfirm_receive_socket();
  pollfd ready = {fd, POLLIN, 0};
  if (poll(&ready, 1, KKCONFIRM_DRAIN_GRACE_US / 1000) != 1 ||
      !(ready.revents & POLLIN))
    return false;
  uint8_t frame[64];
  return recv(fd, frame, sizeof(frame), MSG_PEEK | MSG_DONTWAIT) ==
             sizeof(frame) &&
         memcmp(frame, "?##", 3) == 0 && ((frame[3] << 8) | frame[4]) == id;
}

// Every frame still queued, through a marker, so none in flight is missed.
int kkconfirm_drain(void) {
  // Some tests drain before the first preload has initialized USB.
  if (kkconfirm_fd < 0) return -KKCONFIRM_MSGS_PER_SCREEN;
  int n = pending_screens * KKCONFIRM_MSGS_PER_SCREEN;
  pending_screens = 0;
  const int consumed = kkconfirm_consumeThroughMarker();
  if (consumed < 0) return -1;
  // Discount the trailing rejection pair.
  return n + consumed - KKCONFIRM_MSGS_PER_SCREEN;
}

// Queue a host Cancel behind the confirmations already preloaded, so a later
// PIN prompt is cancelled as a host would.
bool kkconfirm_sendCancel(void) {
  return kkconfirm_sendTiny(MessageType_MessageType_Cancel, NULL, 0);
}

// Read real encoded USB response frames from the confirmation client's UDP
// socket. This remains outside firmware code and survives the shared frame
// arena's mandatory wipe on completion of an inbound request.
bool kkconfirm_readResponse(uint16_t expected, const pb_field_t* fields,
                            void* result) {
  uint8_t payload[2048] = {};
  // Every message, wanted or not, is tracked by its announced length. A frame
  // starts a message only when the previous one is complete: continuation
  // payload is arbitrary protobuf and may legitimately begin with "##".
  size_t announced = 0, consumed = 0;
  bool matching = false;
  for (int idle_us = 0; idle_us < KKCONFIRM_DRAIN_GRACE_US;) {
    uint8_t frame[64] = {};
    const ssize_t count =
        recv(kkconfirm_fd, frame, sizeof(frame), MSG_DONTWAIT);
    if (count <= 0) {
      usleep(1000);
      idle_us += 1000;
      continue;
    }
    if (count != sizeof(frame) || frame[0] != '?') return false;
    size_t offset = 1;
    if (consumed == announced) {
      if (frame[1] != '#' || frame[2] != '#') return false;
      matching = ((uint16_t(frame[3]) << 8) | frame[4]) == expected;
      announced = (uint32_t(frame[5]) << 24) | (uint32_t(frame[6]) << 16) |
                  (uint32_t(frame[7]) << 8) | frame[8];
      consumed = 0;
      offset = 9;
      if (matching && announced > sizeof(payload)) return false;
    }
    const size_t available = sizeof(frame) - offset;
    const size_t take =
        announced - consumed < available ? announced - consumed : available;
    if (matching) memcpy(payload + consumed, frame + offset, take);
    consumed += take;
    if (matching && consumed == announced) {
      pb_istream_t stream = pb_istream_from_buffer(payload, announced);
      return pb_decode(&stream, fields, result);
    }
  }
  return false;
}

// Message ids of every response already sent, in order, consuming them. A
// refusal test uses it to show a response type was never emitted.
std::vector<uint16_t> kkconfirm_readResponseIds(void) {
  std::vector<uint16_t> ids;
  size_t announced = 0, consumed = 0;
  for (int idle_us = 0; idle_us < KKCONFIRM_DRAIN_GRACE_US;) {
    uint8_t frame[64] = {};
    const ssize_t count =
        recv(kkconfirm_fd, frame, sizeof(frame), MSG_DONTWAIT);
    if (count <= 0) {
      usleep(1000);
      idle_us += 1000;
      continue;
    }
    size_t offset = 1;
    if (consumed == announced) {
      ids.push_back((uint16_t(frame[3]) << 8) | frame[4]);
      announced = (uint32_t(frame[5]) << 24) | (uint32_t(frame[6]) << 16) |
                  (uint32_t(frame[7]) << 8) | frame[8];
      consumed = 0;
      offset = 9;
    }
    const size_t available = sizeof(frame) - offset;
    consumed +=
        announced - consumed < available ? announced - consumed : available;
  }
  return ids;
}

extern "C" {
#include "keepkey/board/confirm_sm.h"
}

TEST(Confirmation, FailedButtonRequestDoesNotWait) {
  const auto type = ButtonRequestType_ButtonRequest_Other;
  ButtonRequest request = {};
  request.has_code = true;
  request.code = type;
  const std::function<bool()> prompts[] = {
      [&] { return confirm(type, "Test", "Body"); },
      [&] { return confirm_with_wide_title(type, "Test", "Body"); },
      [&] { return confirm_constant_power(type, "Test", "Body"); },
      [&] { return confirm_constant_power_paged(type, "Test", "Body"); },
      [&] {
        return confirm_with_custom_button_request(&request, "Test", "Body");
      },
      [&] {
        return confirm_with_custom_layout(layout_standard_notification, type,
                                          "Test", "Body");
      },
      [&] {
        return confirm_address_with_custom_layout(layout_standard_notification,
                                                  type, "Test", "Body");
      },
      [&] { return confirm_with_icon(type, NO_ICON, "Test", "Body"); },
      [&] { return review(type, "Test", "Body"); },
      [&] { return review_with_icon(type, NO_ICON, "Test", "Body"); },
      [&] { return review_immediate(type, "Test", "Body"); }};
  for (const auto& prompt : prompts) {
    SCOPED_TRACE(&prompt - prompts);
    ASSERT_TRUE(kkconfirm_preload(1, 0));
    kkconfirm_capture_start();
    kk_test_fail_next_write();
    EXPECT_FALSE(prompt());
    EXPECT_TRUE(kkconfirm_capture_finish().empty());
    EXPECT_EQ(KKCONFIRM_MSGS_PER_SCREEN, kkconfirm_drain());
  }
}

TEST(Confirmation, FailedPageRequestStopsBeforeDrawing) {
  const char body[] = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\n";
  const auto type = ButtonRequestType_ButtonRequest_ConfirmWord;
  const int approvals = 8;
  for (bool backup : {false, true}) {
    SCOPED_TRACE(backup);
    ASSERT_TRUE(kkconfirm_preload(approvals, 0));
    size_t requests = 0;
    kk_test_set_message_hook([&](MessageType id, const void*) {
      if (id == MessageType_MessageType_ButtonRequest && ++requests == 2)
        kk_test_fail_next_write();
    });
    kkconfirm_capture_start();
    const bool ok = backup ? confirm_constant_power_paged(type, "Test", body)
                           : confirm(type, "Test", "%s", body);
    kk_test_set_message_hook({});
    EXPECT_FALSE(ok);
    EXPECT_EQ(2u, requests);
    EXPECT_EQ(1u, kkconfirm_capture_finish().size());
    EXPECT_EQ((approvals - 1) * KKCONFIRM_MSGS_PER_SCREEN, kkconfirm_drain());
  }
}

TEST(Confirmation, FailedDiceRequestDoesNotPoll) {
  ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  ASSERT_TRUE(kkconfirm_sendCancel());
  char rolls[DICE_MAX_ROLLS] = {};
  kk_test_fail_next_write();
  EXPECT_FALSE(dice_input_collect(rolls, 1));
  EXPECT_EQ(-1, kkconfirm_drain());  // The queued Cancel is still unread.
}

TEST(Confirmation, BackupSubpagesConsumeTheirOwnAcknowledgements) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  const char body[] = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\n";
  size_t pages = 0;
  for (const char* cursor = body; *cursor;) {
    const size_t take = confirm_constant_power_subpage_take(cursor);
    ASSERT_GT(take, 0u);
    cursor += take;
    pages++;
  }
  ASSERT_GT(pages, 1u);
  const uint8_t yes[] = {0x08, 0x01};
  const uint8_t no[] = {0x08, 0x00};
  // Decisions can arrive before acknowledgements on the separate debug link.
  for (size_t page = 0; page < pages; page++) {
    ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_DebugLinkDecision,
                                   yes, sizeof(yes)));
    ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_ButtonAck, NULL, 0));
  }
  ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_ButtonAck, NULL, 0));
  ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_DebugLinkDecision, no,
                                 sizeof(no)));
  EXPECT_TRUE(confirm_constant_power_paged(
      ButtonRequestType_ButtonRequest_ConfirmWord, "Backup", body));
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Confirmation, DrainCountsUnusedFramesAndClearsTheLastTinyMessage) {
  ASSERT_TRUE(kkconfirm_preload(2, 1));
  EXPECT_EQ(6, kkconfirm_drain());
  ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  ASSERT_TRUE(kkconfirm_sendCancel());
  EXPECT_EQ(-1, kkconfirm_drain());
  EXPECT_FALSE(msg_session_end_pending());
  EXPECT_EQ(-2, kkconfirm_drain());
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_EQ(0, kkconfirm_drain());
}

// The emulator reads a PING as an empty packet, so polling until the queue
// read empty stopped there and left the rejection behind it to answer the
// next confirmation. The preload flush must consume through its marker.
TEST(Confirmation, PreloadFlushesPastAnApparentlyEmptyQueue) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  static const char ping[] = "PINGPING";
  ASSERT_TRUE(kkconfirm_send(ping, sizeof(ping) - 1));
  ASSERT_TRUE(kkconfirm_sendDecision(false));
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EXPECT_TRUE(confirm(ButtonRequestType_ButtonRequest_Other, "Test", "Body"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// A flush that timed out leaves its marker queued. The next flush must skip
// that marker and wait for its own: ending early let its own marker reach the
// tiny-message decoder as a malformed packet.
TEST(Confirmation, StaleQueueMarkerDoesNotEndTheNextFlush) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  ASSERT_TRUE(kkconfirm_sendMarker(kkconfirm_marker_seq));  // already consumed
  EXPECT_EQ(-KKCONFIRM_MSGS_PER_SCREEN, kkconfirm_drain());
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EXPECT_TRUE(confirm(ButtonRequestType_ButtonRequest_Other, "Test", "Body"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// A client of the emulator's debug "usb" port. The emulator answers PING with
// PONG and from then on sends debug-channel output to this socket.
static int kkconfirm_debug_fd = -1;
bool kkconfirm_openDebugPeer(void) {
  if (!kkconfirm_preload(0, 0) || kkconfirm_drain() != 0) return false;
  if (kkconfirm_debug_fd < 0)
    kkconfirm_debug_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (kkconfirm_debug_fd < 0) return false;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(kkconfirm_main_port() + 1);  // debug "usb" port
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  static const char ping[] = {'P', 'I', 'N', 'G', 'P', 'I', 'N', 'G'};
  if (sendto(kkconfirm_debug_fd, ping, sizeof(ping), 0, (struct sockaddr*)&addr,
             sizeof(addr)) != (ssize_t)sizeof(ping))
    return false;
  // The debug socket delivers independently of the main confirmation queue.
  for (int idle_us = 0; idle_us < KKCONFIRM_DRAIN_GRACE_US; idle_us += 1000) {
    if (kkconfirm_pollTiny()) return false;
    uint8_t pong[64] = {};
    const ssize_t size =
        recv(kkconfirm_debug_fd, pong, sizeof(pong), MSG_DONTWAIT);
    if (size >= 0) return size == 8 && memcmp(pong, "PONGPONG", 8) == 0;
    usleep(1000);
  }
  return false;
}

bool kkconfirm_readDebugFrame(uint8_t frame[64]) {
  for (int idle_us = 0; idle_us < KKCONFIRM_DRAIN_GRACE_US; idle_us += 1000) {
    if (recv(kkconfirm_debug_fd, frame, 64, MSG_DONTWAIT) == 64) return true;
    usleep(1000);
  }
  return false;
}

// Answers the device's next PinMatrixRequest as a host does, from its own
// thread while the caller blocks in pin_protect(): once the request frame
// arrives the scrambled matrix is final, so send the positions of `pin` in it.
std::thread kkconfirm_answerPinMatrix(const std::string& pin) {
  // Bind the emulator's main port to this client before the wait starts.
  kkconfirm_preload(0, 0);
  kkconfirm_drain();
  return std::thread([pin] {
    PinMatrixRequest request = {};
    bool requested = false;
    for (int i = 0; i < 25 && !requested; ++i) {
      requested =
          kkconfirm_readResponse(MessageType_MessageType_PinMatrixRequest,
                                 PinMatrixRequest_fields, &request);
    }
    const std::string matrix = get_pin_matrix();
    std::string positions;
    for (char digit : pin) {
      positions += static_cast<char>('1' + matrix.find(digit));
    }
    std::vector<uint8_t> ack = {0x0a, static_cast<uint8_t>(positions.size())};
    ack.insert(ack.end(), positions.begin(), positions.end());
    kkconfirm_sendTiny(MessageType_MessageType_PinMatrixAck, ack.data(),
                       static_cast<uint8_t>(ack.size()));
  });
}
