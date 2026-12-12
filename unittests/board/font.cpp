extern "C" {
#include "keepkey/board/font.h"
#include "keepkey/board/draw.h"
#include "trezor/crypto/sha2.h"
}

#include "gtest/gtest.h"
#include <algorithm>
#include <array>
#include <iterator>
#include <map>
#include <string>

namespace {
void expectDistinctShortStrings(const Font* font) {
  std::map<std::array<uint32_t, 10>, std::string> seen;
  const auto check = [&](const std::string& text) {
    std::array<uint32_t, 10> pixels = {};
    size_t left = 0;
    for (const char c : text) {
      const CharacterImage* glyph = font_get_char(font, c);
      ASSERT_NE(nullptr, glyph);
      ASSERT_EQ(pixels.size(), glyph->height);
      ASSERT_LE(left + glyph->width, 32u);
      // Exercise the actual renderer, independent of how the mask is packed.
      uint8_t mask[32 * 10] = {};
      Canvas canvas{mask, glyph->height, glyph->width, false};
      DrawableParams params{1, 0, 0};
      ASSERT_TRUE(
          draw_char_with_shift(&canvas, &params, nullptr, nullptr, glyph));
      for (size_t y = 0; y < glyph->height; ++y)
        for (size_t x = 0; x < glyph->width; ++x)
          if (mask[y * glyph->width + x])
            pixels[y] |= uint32_t(1) << (left + x);
      left += glyph->width;
    }
    // Trailing blank columns are invisible when a reviewed value ends here.
    const auto inserted = seen.emplace(pixels, text);
    EXPECT_TRUE(inserted.second)
        << "Review strings [" << inserted.first->second << "] and [" << text
        << "] have identical pixels";
  };
  // Signed text escapes whitespace. Compare every visible ASCII character
  // and every pair: distinct individual glyphs alone miss quote collisions.
  for (int first = 0x21; first <= 0x7e; ++first) {
    const std::string prefix(1, static_cast<char>(first));
    check(prefix);
    for (int second = 0x21; second <= 0x7e; ++second) {
      check(prefix + static_cast<char>(second));
    }
  }
}
}  // namespace

TEST(FontDisclosure, BodyDistinguishesShortPrintableStrings) {
  expectDistinctShortStrings(get_body_font());
}

TEST(FontDisclosure, TitleDistinguishesShortPrintableStrings) {
  expectDistinctShortStrings(get_title_font());
}

TEST(FontDisclosure, OriginalGlyphsAndFallbackRenderExactly) {
  // Original byte-mask SHA-256 over (code, width, height, rendered pixels)
  // for each font in table order, followed by that font's fallback glyph.
  const uint8_t expected[32] = {0xc3, 0x98, 0xc8, 0xd9, 0x0a, 0xf8, 0x44, 0xf6,
                                0x92, 0x75, 0x2b, 0x1f, 0x30, 0xc6, 0xfd, 0x4e,
                                0x07, 0xfa, 0x13, 0x85, 0x93, 0x1d, 0x40, 0x5d,
                                0x03, 0xa3, 0x35, 0xac, 0x55, 0xab, 0x0e, 0x04};
  SHA256_CTX sha;
  sha256_Init(&sha);
  for (const Font* font : {get_body_font(), get_title_font(), get_pin_font()}) {
    for (int i = 0; i <= font->length; ++i) {
      const uint8_t code = i == font->length ? 0 : font->characters[i].code;
      const CharacterImage* glyph =
          font_get_char(font, static_cast<char>(code));
      ASSERT_NE(nullptr, glyph);
      ASSERT_LE(glyph->width, 12);
      ASSERT_LE(glyph->height, 12);
      const uint8_t metadata[] = {code, static_cast<uint8_t>(glyph->width),
                                  static_cast<uint8_t>(glyph->height)};
      std::array<uint8_t, 144> pixels;
      pixels.fill(0x27);
      Canvas canvas{pixels.data(), glyph->height, glyph->width, false};
      DrawableParams params{0xd3, 0, 0};
      uint16_t x = 0, y = 0;
      ASSERT_TRUE(draw_char_with_shift(&canvas, &params, &x, &y, glyph));
      EXPECT_EQ(x, glyph->width);
      EXPECT_EQ(y, glyph->height);
      sha256_Update(&sha, metadata, sizeof(metadata));
      sha256_Update(&sha, pixels.data(), glyph->width * glyph->height);
    }
  }
  uint8_t digest[32];
  sha256_Final(&sha, digest);
  EXPECT_TRUE(std::equal(std::begin(expected), std::end(expected), digest));
}
