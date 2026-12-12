"""Produce the firmware copy of font.c with one bit per glyph pixel.

The original byte masks remain the source for bootloader builds and for the
Python OLED tests. Glyphs are row-major without padding between rows.
"""

import re
import sys
from pathlib import Path

GLYPH = re.compile(
    r'static const uint8_t\s+(\w+)\[([^\]]+)\]\s*=\s*\{([^}]+)\};')
IMAGE = re.compile(
    r'static const CharacterImage\s+\w+\s*=\s*\{\s*(\w+),\s*(\d+),\s*(\d+)\s*\};')


def pack(source):
    dimensions = IMAGE.findall(source)
    remaining = {name: int(w) * int(h) for name, w, h in dimensions}
    if len(remaining) != 204 or len(dimensions) != 204:
        raise ValueError("Expected the 204 built-in glyphs")

    def mask(match):
        name, extent, body = match.groups()
        pixels = bytes(int(v.strip(), 0) for v in body.split(',') if v.strip())
        count = 1
        for factor in extent.split('*'):
            count *= int(factor.strip())
        if len(pixels) != remaining.pop(name) or len(pixels) != count:
            raise ValueError("Glyph size mismatch for " + name)
        data = bytearray((count + 7) // 8)
        for i, value in enumerate(pixels):
            # draw_char_impl paints only zeros. The locked icon's one 0x0f
            # byte is transparent, exactly like the 0xff background.
            if value == 0:
                data[i >> 3] |= 1 << (i & 7)
            elif value != 255 and not (name == "image_font_locked_12x10" and value == 15):
                raise ValueError("Unexpected glyph transparency in " + name)
        values = ", ".join("0x%02x" % b for b in data)
        return "static const uint8_t %s[] = {%s};" % (name, values)

    packed = GLYPH.sub(mask, source)
    if remaining:
        raise ValueError("Missing glyphs: " + ", ".join(sorted(remaining)))
    return packed


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(pack(Path(sys.argv[1]).read_text(encoding="utf-8")),
                                 encoding="utf-8")
