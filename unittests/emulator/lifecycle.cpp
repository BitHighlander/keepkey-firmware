extern "C" {
#include "keepkey/emulator/libkkemu.h"
#include "keepkey/board/keepkey_display.h"
#include "keepkey/board/timer.h"
#include "keepkey/firmware/storage.h"
}
#include "gtest/gtest.h"
#include <atomic>
#include <chrono>
#include <cstring>
#include <ctime>
#include <thread>
#include <vector>
#include <unistd.h>

class EmulatorLifecycle : public ::testing::Test {
 protected:
  std::vector<uint8_t> flash = std::vector<uint8_t>(KKEMU_FLASH_SIZE, 0xff);
  void SetUp() override {
    ASSERT_EQ(0, kkemu_init(flash.data(), flash.size()));
    // This test drives the firmware clock explicitly, as threaded hosts do.
    ualarm(0, 0);
    uint8_t frame[2048];
    while (kkemu_pop_frame(frame)) {
    }
  }
  void TearDown() override {
    kkemu_shutdown();
    ualarm(0, 0);
  }
  static void capture(unsigned value) {
    Canvas* canvas = display_canvas();
    for (size_t y = 0; y < 64; ++y)
      for (size_t x = 0; x < 256; ++x)
        canvas->buffer[y * 256 + x] = ((value >> (x % 16)) & 1) ? 255 : 0;
    canvas->dirty = true;
    display_refresh();
  }
  static unsigned decode(const uint8_t* frame) {
    unsigned value = 0;
    for (unsigned x = 0; x < 16; ++x)
      if (frame[x]) value |= 1u << x;
    return value;
  }
};

TEST_F(EmulatorLifecycle, OverflowPreservesUnreadFramesAndRetriesDroppedFrame) {
  for (unsigned i = 1; i <= 65; ++i) capture(i);
  uint8_t frame[2048];
  for (unsigned i = 1; i <= 64; ++i) {
    ASSERT_EQ(1, kkemu_pop_frame(frame));
    EXPECT_EQ(i, decode(frame));
  }
  EXPECT_EQ(0, kkemu_pop_frame(frame));
  capture(65);  // previous drop must not suppress this retry as a duplicate
  ASSERT_EQ(1, kkemu_pop_frame(frame));
  EXPECT_EQ(65u, decode(frame));
}

TEST_F(EmulatorLifecycle, ConcurrentCaptureNeverTearsOrReordersUnreadSlots) {
  std::atomic<bool> done{false};
  std::thread producer([&] {
    for (unsigned i = 1; i <= 2000; ++i) capture(i);
    done.store(true);
  });
  uint8_t frame[2048];
  unsigned previous = 0, received = 0;
  for (;;) {
    if (!kkemu_pop_frame(frame)) {
      if (done.load()) break;
      std::this_thread::yield();
      continue;
    }
    unsigned value = decode(frame);
    EXPECT_GT(value, previous);
    for (size_t i = 0; i < sizeof(frame); ++i)
      EXPECT_EQ((value >> (i % 16)) & 1 ? 255 : 0, frame[i]);
    previous = value;
    ++received;
  }
  producer.join();
  EXPECT_GT(received, 0u);
}

TEST_F(EmulatorLifecycle, ShutdownStopsPollThreadAndAllowsRestart) {
  ASSERT_EQ(0, kkemu_start());
  usleep(20000);
  kkemu_shutdown();
  EXPECT_EQ(0, kkemu_is_running());
  EXPECT_EQ(-1, kkemu_start());
  ASSERT_EQ(0, kkemu_init(flash.data(), flash.size()));
  ualarm(0, 0);
  ASSERT_EQ(0, kkemu_start());
  usleep(20000);
  kkemu_shutdown();
  EXPECT_EQ(0, kkemu_is_running());
}

TEST_F(EmulatorLifecycle, ShutdownWakesConfirmationWaitingForHostDecision) {
  // Ping {button_protection:true}: park the actual firmware confirm loop.
  uint8_t request[64] = {'?', '#', '#', 0, 1, 0, 0, 0, 2, 0x10, 1};
  ASSERT_EQ(0, kkemu_write(request, sizeof(request), KKEMU_IFACE_MAIN));
  ASSERT_EQ(0, kkemu_start());
  bool waiting = false;
  for (int i = 0; i < 500 && !waiting; ++i) {
    uint8_t reply[64];
    if (kkemu_read(reply, sizeof(reply), KKEMU_IFACE_MAIN) == 64)
      waiting = reply[3] == 0 && reply[4] == 26;  // ButtonRequest
    if (!waiting) usleep(1000);
  }
  ASSERT_TRUE(waiting);
  kkemu_shutdown();
  EXPECT_EQ(0, kkemu_is_running());
}

TEST_F(EmulatorLifecycle, UnlockReleasesLockAcquiredBeforeConcurrentStop) {
  ASSERT_EQ(0, kkemu_start());
  kkemu_lock();
  usleep(50000);  // let the poll thread block on the lock we hold
  std::atomic<bool> stopped{false};
  std::thread stopper([&] {
    kkemu_stop();
    stopped.store(true);
  });
  // A stop request no longer drops mutex ownership. A second acquisition
  // must not report success and let its unlock release our outer snapshot.
  usleep(100000);
  EXPECT_EQ(0, kkemu_trylock());
  kkemu_unlock();  // must still release the acquisition made while running
  for (int i = 0; i < 2000 && !stopped.load(); ++i) usleep(1000);
  if (!stopped.load()) {
    stopper.detach();
    FAIL() << "kkemu_stop() never joined: the lock was not released";
  }
  stopper.join();
  ASSERT_EQ(0, kkemu_start());  // a leaked lock would park the new poll thread
  bool acquired = false;
  for (int i = 0; i < 2000 && !acquired; ++i)
    if (!(acquired = kkemu_trylock())) usleep(1000);
  ASSERT_TRUE(acquired);
  kkemu_unlock();
}

// Serve any queued request in host-driven mode; a leftover wake Cancel would
// be answered with an unsolicited Failure.
static bool hostPollAnswersNothing() {
  for (int i = 0; i < 10; ++i) EXPECT_EQ(0, kkemu_poll());
  uint8_t reply[64];
  return kkemu_read(reply, sizeof(reply), KKEMU_IFACE_MAIN) == 0;
}

TEST_F(EmulatorLifecycle, StopOfIdlePollThreadLeavesNoCancelBehind) {
  ASSERT_EQ(0, kkemu_start());
  usleep(20000);
  kkemu_stop();
  EXPECT_TRUE(hostPollAnswersNothing());
}

TEST_F(EmulatorLifecycle, StopDiscardsCancelThePollThreadNeverRead) {
  ASSERT_EQ(0, kkemu_start());
  kkemu_lock();  // the thread blocks on the lock, so stop must inject a Cancel
  usleep(50000);
  std::thread stopper([] { kkemu_stop(); });
  usleep(100000);  // past the stop's quiesce wait: the Cancel is queued now
  kkemu_unlock();  // the thread takes the lock, sees the flag and exits
  stopper.join();
  EXPECT_TRUE(hostPollAnswersNothing());
}

TEST_F(EmulatorLifecycle, HostDrivenDelaysAdvanceWithoutSignals) {
  uint32_t before = getSysTime();
  delay_ms(10);
  EXPECT_EQ(10u, getSysTime() - before);
  before = getSysTime();
  delay_ms_with_callback(10, [] {}, 2);
  EXPECT_EQ(10u, getSysTime() - before);
}

// A queued host packet cuts the tick's sleep short for the main loop's
// every-millisecond callback only; a slower callback (the PIN backoff's
// progress bar) must not spin on a packet it never reads.
TEST_F(EmulatorLifecycle, QueuedHostPacketWakesOnlyTheMainLoop) {
  static int calls, waits;
  timer_set_host_packet_wait([](int) {
    waits++;
    return 1;
  });
  calls = waits = 0;
  uint32_t before = getSysTime();
  delay_ms_with_callback(10, [] { calls++; }, 2);
  timer_set_host_packet_wait(nullptr);
  EXPECT_EQ(0, waits);
  EXPECT_EQ(5, calls);
  EXPECT_EQ(10u, getSysTime() - before);
}

namespace {
enum class Arrival { MidTick, AtDeadline, None };
uint64_t scripted_now;
std::vector<Arrival> arrivals;
size_t next_arrival;
std::vector<uint32_t> callback_ticks;

uint64_t scriptedClock(void) { return scripted_now; }

// Each wait either sees a packet before the tick is due, or lasts until the
// tick is due and then sees a packet (AtDeadline) or nothing (None).
int scriptedPacketWait(int ms) {
  Arrival arrival =
      next_arrival < arrivals.size() ? arrivals[next_arrival++] : Arrival::None;
  if (arrival == Arrival::MidTick) return 1;
  scripted_now += ms;
  return arrival == Arrival::AtDeadline;
}
}  // namespace

// On a scripted clock: a packet that lands before the tick is due runs the
// main loop's callback again on the same tick; a packet that lands exactly on
// the deadline waits for the tick, so no callback sees a stale tick.
TEST_F(EmulatorLifecycle, QueuedHostPacketRerunsTheCallbackUntilTheTick) {
  scripted_now = 1000;
  arrivals = {Arrival::MidTick, Arrival::MidTick, Arrival::None,
              Arrival::AtDeadline};
  next_arrival = 0;
  callback_ticks.clear();
  timer_set_monotonic_clock(scriptedClock);
  timer_set_host_packet_wait(scriptedPacketWait);
  uint32_t before = getSysTime();
  delay_ms_with_callback(5, [] { callback_ticks.push_back(getSysTime()); }, 1);
  timer_set_host_packet_wait(nullptr);
  timer_set_monotonic_clock(nullptr);
  std::vector<uint32_t> expected = {0, 0, 0, 1, 2, 3, 4};
  for (uint32_t& tick : expected) tick += before;
  EXPECT_EQ(expected, callback_ticks);
  EXPECT_EQ(arrivals.size(), next_arrival);
  EXPECT_EQ(5u, getSysTime() - before);
  EXPECT_EQ(1005u, scripted_now);
}

// A clock switch drops the previous clock's tick deadline. Kept across the
// switch, a deadline from the scripted clock made the real clock replay a
// one-second burst of ticks, and one from the real clock froze the scripted
// clock.
TEST_F(EmulatorLifecycle, ClockSwitchStartsANewTickBaseline) {
  // Scripted clock to real clock.
  scripted_now = 1000;
  timer_set_monotonic_clock(scriptedClock);
  timer_poll_ticks(0);  // scripted-clock baseline, as the poll loop sets it
  uint32_t before = getSysTime();
  scripted_now += 5;
  timer_wait_ticks();
  EXPECT_EQ(5u, getSysTime() - before);
  timer_set_monotonic_clock(nullptr);
  before = getSysTime();
  timer_wait_ticks();
  EXPECT_EQ(0u, getSysTime() - before);

  // Real clock to scripted clock.
  timer_poll_ticks(0);  // real-clock baseline
  timer_set_monotonic_clock(scriptedClock);
  before = getSysTime();
  timer_wait_ticks();
  EXPECT_EQ(0u, getSysTime() - before);
  scripted_now += 50;
  timer_wait_ticks();
  EXPECT_EQ(50u, getSysTime() - before);
  timer_set_monotonic_clock(nullptr);
}

TEST_F(EmulatorLifecycle, ThreePinFailuresStillReachPinPrompt) {
  storage_setPin("1234");
  for (int i = 0; i < 3; ++i) storage_increasePinFails();
  session_clear(true);
  uint8_t request[64] = {'?', '#', '#', 0, 1, 0, 0, 0, 2, 0x18, 1};
  ASSERT_EQ(0, kkemu_write(request, sizeof(request), KKEMU_IFACE_MAIN));
  auto began = std::chrono::steady_clock::now();
  ASSERT_EQ(0, kkemu_start());
  bool prompt = false;
  while (std::chrono::steady_clock::now() - began < std::chrono::seconds(12)) {
    uint8_t reply[64];
    if (kkemu_read(reply, sizeof(reply), KKEMU_IFACE_MAIN) == 64 &&
        reply[3] == 0 && reply[4] == 18) {
      prompt = true;
      break;
    }
    usleep(1000);
  }
  EXPECT_TRUE(prompt);
  // The fix must not remove the real seven-second backoff at fail_count=3.
  EXPECT_GE(std::chrono::steady_clock::now() - began, std::chrono::seconds(7));
  EXPECT_EQ(0, kkemu_stop_timeout(1000));
}

TEST_F(EmulatorLifecycle, TimeoutPreservesOwnershipAndCanBeRetried) {
  ASSERT_EQ(0, kkemu_start());
  kkemu_lock();
  usleep(50000);  // park the poll thread on the host-owned lock
  std::atomic<int> stopped{0};
  auto began = std::chrono::steady_clock::now();
  std::thread stopper([&] { stopped = kkemu_shutdown_timeout(100); });
  stopper.join();
  EXPECT_EQ(-1, stopped.load());
  EXPECT_LT(std::chrono::steady_clock::now() - began,
            std::chrono::milliseconds(500));
  EXPECT_EQ(1, kkemu_is_running());
  EXPECT_EQ(-1, kkemu_start());
  EXPECT_EQ(0, kkemu_poll());  // cannot run a second firmware loop
  std::atomic<int> acquired{1};
  std::thread reader([&] {
    acquired = kkemu_trylock();
    if (acquired) kkemu_unlock();
  });
  reader.join();
  EXPECT_EQ(0, acquired.load());
  kkemu_unlock();
  ASSERT_EQ(0, kkemu_stop_timeout(1000));
  EXPECT_TRUE(hostPollAnswersNothing());
  EXPECT_EQ(0, kkemu_shutdown_timeout(1000));
  ASSERT_EQ(0, kkemu_init(flash.data(), flash.size()));
  ASSERT_EQ(0, kkemu_start());
  EXPECT_EQ(0, kkemu_shutdown_timeout(1000));
}

TEST_F(EmulatorLifecycle, FullInputRingDoesNotDefeatStopDeadline) {
  ASSERT_EQ(0, kkemu_start());
  kkemu_lock();
  usleep(50000);
  uint8_t request[64] = {'?', '#', '#', 0, 1};
  unsigned queued = 0;
  while (kkemu_write(request, sizeof(request), KKEMU_IFACE_MAIN) == 0) ++queued;
  ASSERT_GT(queued, 0u);
  auto began = std::chrono::steady_clock::now();
  std::atomic<int> result{0};
  std::thread stopper([&] { result = kkemu_stop_timeout(100); });
  stopper.join();
  EXPECT_EQ(-1, result.load());
  EXPECT_LT(std::chrono::steady_clock::now() - began,
            std::chrono::milliseconds(500));
  kkemu_unlock();
  EXPECT_EQ(0, kkemu_shutdown_timeout(1000));
}

TEST_F(EmulatorLifecycle, StopDuringPinBackoffTimesOutThenJoins) {
  storage_setPin("1234");
  for (int i = 0; i < 3; ++i) storage_increasePinFails();
  session_clear(true);
  uint8_t request[64] = {'?', '#', '#', 0, 1, 0, 0, 0, 2, 0x18, 1};
  ASSERT_EQ(0, kkemu_write(request, sizeof(request), KKEMU_IFACE_MAIN));
  ASSERT_EQ(0, kkemu_start());
  usleep(100000);
  EXPECT_EQ(-1, kkemu_stop_timeout(100));
  EXPECT_EQ(-1, kkemu_start());
  EXPECT_EQ(0, kkemu_trylock());
  EXPECT_EQ(0, kkemu_shutdown_timeout(12000));
}

// The scrambled PIN digits are drawn by an animation, and a PIN prompt waits
// for the host inside pin_request() without returning to the poll loop. These
// tests read the OLED frames a threaded host (KeepKey Desktop) receives and
// require all nine digits on screen, not just the "Enter Your PIN" prompt.
class EmulatorPinMatrix : public EmulatorLifecycle {
 protected:
  static void send(uint16_t type, std::vector<uint8_t> payload = {},
                   int iface = KKEMU_IFACE_MAIN) {
    uint8_t packet[64] = {'?', '#', '#', uint8_t(type >> 8),     uint8_t(type),
                          0,   0,   0,   uint8_t(payload.size())};
    memcpy(packet + 9, payload.data(), payload.size());
    ASSERT_EQ(0, kkemu_write(packet, sizeof(packet), iface));
  }
  // Type of the next message on the main interface, answering any confirm on
  // the way as the host and its user would (ButtonAck + DebugLinkDecision).
  uint16_t nextMessageAcceptingConfirms() {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
      uint8_t reply[64];
      drainFrames();
      if (kkemu_read(reply, sizeof(reply), KKEMU_IFACE_MAIN) != 64 ||
          memcmp(reply, "?##", 3) != 0) {
        usleep(1000);
        continue;
      }
      uint16_t type = uint16_t(reply[3] << 8 | reply[4]);
      if (type != 26) return type;                 // ButtonRequest
      send(27);                                    // ButtonAck
      send(100, {0x08, 0x01}, KKEMU_IFACE_DEBUG);  // DebugLinkDecision yes
    }
    return 0;
  }
  void drainFrames() {
    while (kkemu_pop_frame(last_frame)) frames++;
  }
  static bool gridDrawn(const uint8_t* frame) {
    // Final 8x12 glyphs for 1 through 9, low bit at the left.
    static const uint8_t digits[9][12] = {
        {28, 30, 30, 24, 24, 24, 24, 24, 24, 24, 24, 24},
        {63, 127, 192, 192, 192, 124, 62, 3, 3, 3, 255, 255},
        {63, 127, 192, 192, 192, 126, 126, 192, 192, 192, 127, 63},
        {120, 120, 108, 108, 102, 102, 99, 255, 255, 96, 96, 96},
        {255, 255, 3, 3, 3, 63, 126, 192, 192, 192, 127, 62},
        {60, 126, 3, 3, 3, 63, 127, 195, 195, 195, 126, 60},
        {255, 255, 192, 192, 96, 96, 48, 48, 24, 24, 12, 12},
        {60, 126, 195, 195, 195, 126, 126, 195, 195, 195, 126, 60},
        {60, 126, 195, 195, 195, 254, 252, 192, 192, 192, 126, 60}};
    unsigned seen = 0;
    for (int cell = 0; cell < 9; ++cell) {
      unsigned matches = 0x1ff;
      for (int i = 0; i < 96; ++i) {
        int x = 200 + cell % 3 * 19 + i % 8, y = 8 + cell / 3 * 19 + i / 8;
        if (display_mono_pixel_is_lit(0x11, x, y)) continue;
        bool lit = (frame[x + (y / 8) * 256] >> (y % 8)) & 1;
        for (int d = 0; d < 9; ++d)
          if (lit != ((digits[d][i / 8] >> (i % 8)) & 1)) matches &= ~(1u << d);
      }
      seen |= matches;
    }
    return seen == 0x1ff;
  }
  // The scramble animation lasts PIN_MAX_ANIMATION_MS (1 s).
  ::testing::AssertionResult gridDrawnWithin(std::chrono::milliseconds limit) {
    auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline) {
      drainFrames();
      if (frames && gridDrawn(last_frame)) return ::testing::AssertionSuccess();
      usleep(1000);
    }
    return ::testing::AssertionFailure()
           << "no PIN digit grid on the OLED within " << limit.count()
           << " ms (" << frames << " frames)";
  }
  uint8_t last_frame[2048] = {};
  unsigned frames = 0;
};

TEST_F(EmulatorPinMatrix, CurrentPinPromptDrawsDigitGrid) {
  memset(last_frame, 0xff, sizeof(last_frame));
  EXPECT_FALSE(gridDrawn(last_frame));
  storage_setPin("1234");
  session_clear(true);
  send(1, {0x18, 1});  // Ping {pin_protection: true}
  ASSERT_EQ(0, kkemu_start());
  ASSERT_EQ(18, nextMessageAcceptingConfirms());  // PinMatrixRequest
  EXPECT_TRUE(gridDrawnWithin(std::chrono::milliseconds(1500)));
}

TEST_F(EmulatorPinMatrix, NewPinPromptsDrawDigitGrid) {
  send(4);  // ChangePin: confirm, then new PIN twice
  ASSERT_EQ(0, kkemu_start());
  ASSERT_EQ(18, nextMessageAcceptingConfirms());
  EXPECT_TRUE(gridDrawnWithin(std::chrono::milliseconds(1500)));
  send(19, {0x0a, 1, '1'});  // PinMatrixAck
  ASSERT_EQ(18, nextMessageAcceptingConfirms());
  frames = 0;
  EXPECT_TRUE(gridDrawnWithin(std::chrono::milliseconds(1500)));
}

// Each kind of prompt waits for the host in a loop of its own, and one that
// spins instead of sleeping holds a whole core for as long as it stays open.
// This counts CPU time, not wall time, so a busy machine cannot fail it.
TEST_F(EmulatorPinMatrix, OpenPromptsLeaveTheCoreIdle) {
  const auto next_type = [] {
    uint8_t reply[64];
    for (int i = 0; i < 5000; ++i) {
      if (kkemu_read(reply, sizeof(reply), KKEMU_IFACE_MAIN) == 64)
        return int(reply[4]);
      usleep(1000);
    }
    return 0;
  };
  const struct {
    const char* name;
    uint8_t ping_field;
    int request;
  } prompts[] = {{"confirm", 0x10, 26},      // ButtonRequest
                 {"PIN", 0x18, 18},          // PinMatrixRequest
                 {"passphrase", 0x20, 41}};  // PassphraseRequest
  storage_setPin("1234");
  storage_setPassphraseProtected(true);
  session_clear(true);
  ASSERT_EQ(0, kkemu_start());
  const auto idle_while_open = [&] {
    const auto began = std::chrono::steady_clock::now();
    const std::clock_t cpu = std::clock();
    sleep(1);
    const double busy = double(std::clock() - cpu) / CLOCKS_PER_SEC;
    const std::chrono::duration<double> open =
        std::chrono::steady_clock::now() - began;
    EXPECT_LT(busy / open.count(), 0.3);
    send(20);                   // Cancel
    ASSERT_EQ(3, next_type());  // Failure
  };
  for (const auto& prompt : prompts) {
    SCOPED_TRACE(prompt.name);
    send(1, {prompt.ping_field, 1});  // Ping {<prompt>_protection: true}
    ASSERT_EQ(prompt.request, next_type());
    idle_while_open();
  }
  SCOPED_TRACE("dice");
  // ResetDevice {strength: 128, dice_entropy, dice_only}. The rolls come after
  // a consent screen, an ordinary confirm with the same request code.
  send(14, {0x10, 0x80, 1, 0x50, 1, 0x58, 1});
  ASSERT_EQ(26, next_type());
  send(27);                              // ButtonAck
  send(100, {8, 1}, KKEMU_IFACE_DEBUG);  // DebugLinkDecision: yes
  ASSERT_EQ(26, next_type());
  send(27);
  idle_while_open();
}
