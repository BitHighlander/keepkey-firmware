#ifndef KEEPKEY_FIRMWARE_ERC7730_CONDITION_H
#define KEEPKEY_FIRMWARE_ERC7730_CONDITION_H

#include <stdbool.h>

#include "keepkey/firmware/erc7730_abi_stream.h"
#include "keepkey/firmware/erc7730_program.h"

/* Evaluate conditions that depend only on presence/emptiness. Membership and
 * must-match use signed literal-set replay and are handled separately.
 * The firmware runtime does not call these: the loader accepts only condition
 * opcode 3 ("optional", always shown; ERC7730_CAP_CONDITION_OPCODES), so no
 * condition hides anything on the device. */
bool erc7730_condition_evaluate_basic(const Erc7730Condition* condition,
                                      const Erc7730AbiProgram* program,
                                      const Erc7730AbiCapture* capture,
                                      bool* visible);

bool erc7730_capture_equals_literal(const Erc7730AbiProgram* program,
                                    const Erc7730AbiCapture* capture,
                                    const Erc7730Literal* literal);

#endif
