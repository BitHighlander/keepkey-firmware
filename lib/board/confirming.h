#ifndef KEEPKEY_BOARD_CONFIRMING_H
#define KEEPKEY_BOARD_CONFIRMING_H

#include "keepkey/board/canvas.h"
#include "keepkey/board/variant.h"

/* A private format for immutable built-in frames. Only the address of this
 * specific array selects the decoder, never bytes in a host-supplied icon. */
extern const uint8_t confirming_stream[];
bool draw_confirming(Canvas* canvas, const AnimationFrame* frame,
                     uint8_t color);

#endif
