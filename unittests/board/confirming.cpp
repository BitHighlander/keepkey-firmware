#include "gtest/gtest.h"

#include <cstring>
#include <vector>

extern "C" {
#include "keepkey/board/draw.h"
#include "trezor/crypto/sha2.h"
}

TEST(Confirming, AllFramesMatchOriginalPixelsAndTiming) {
  // SHA-256 of all 64 original RLE frames in order, row-major, each rendered
  // first at full brightness then at 37%. The bootloader-tools build retains
  // that reference renderer and data.
  const uint8_t expected[32] = {0xdd, 0x4a, 0x3f, 0x0b, 0x28, 0x4f, 0x6f, 0x29,
                                0x64, 0x27, 0xe0, 0xaf, 0x6f, 0x48, 0x4d, 0x82,
                                0xe5, 0x42, 0xa1, 0xbe, 0xec, 0xcd, 0xb5, 0x31,
                                0x89, 0x3b, 0x59, 0xfb, 0xf1, 0x77, 0x2b, 0x0e};
  SHA256_CTX sha;
  sha256_Init(&sha);
  const VariantAnimation* hold = get_confirming_animation();
  ASSERT_EQ(64, hold->count);
  ASSERT_EQ(1280u, get_image_animation_duration(hold));
  ASSERT_EQ(get_confirmed_frame(), &hold->frames[63]);
  for (unsigned i = 0; i < hold->count; ++i) {
    SCOPED_TRACE(i);
    // A copy can be drawn in isolation, even without any preceding frames.
    AnimationFrame frame = hold->frames[i];
    Image img = *frame.image;
    frame.image = &img;
    ASSERT_EQ(22, img.w);
    ASSERT_EQ(22, img.h);
    ASSERT_EQ(20, frame.duration);
    ASSERT_EQ(100, frame.color);
    ASSERT_EQ(231, frame.x);
    ASSERT_EQ(2, frame.y);
    for (int color : {100, 37}) {
      frame.color = static_cast<uint8_t>(color);
      uint8_t pixels[24][256];
      memset(pixels, 0x55, sizeof(pixels));
      Canvas canvas{&pixels[0][0], 24, 256, false};
      ASSERT_TRUE(draw_bitmap_mono_rle(&canvas, &frame, false));
      ASSERT_TRUE(canvas.dirty);
      for (unsigned y = 2; y < 24; ++y)
        sha256_Update(&sha, pixels[y] + 231, 22);
      ASSERT_TRUE(draw_bitmap_mono_rle(&canvas, &frame, true));
      for (unsigned y = 0; y < 24; ++y) {
        for (unsigned x = 0; x < 256; ++x) {
          ASSERT_EQ(y >= 2 && x >= 231 && x < 253 ? 0 : 0x55, pixels[y][x]);
        }
      }
    }
  }
  uint8_t digest[32];
  sha256_Final(&sha, digest);
  EXPECT_EQ(0, memcmp(expected, digest, sizeof(digest)));
}

TEST(Confirming, NoOutOfBoundsOrByteSelectedDecoder) {
  uint8_t pixels[484] = {0};
  Canvas canvas{pixels, 22, 22, false};
  AnimationFrame frame = *get_confirmed_frame();
  frame.x = 1;
  frame.y = 0;
  EXPECT_FALSE(draw_bitmap_mono_rle(&canvas, &frame, false));
  EXPECT_FALSE(canvas.dirty);

  // An icon with identical bytes from RAM must follow normal RLE validation.
  Image img = *frame.image;
  std::vector<uint8_t> copy(img.data, img.data + img.length);
  img.data = copy.data();
  frame.image = &img;
  frame.x = 0;
  const bool valid = draw_bitmap_mono_rle_valid(img.data, img.length, 22, 22);
  EXPECT_EQ(valid, draw_bitmap_mono_rle(&canvas, &frame, false));
  EXPECT_EQ(valid, canvas.dirty);
}
