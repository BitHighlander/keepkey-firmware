#ifndef KEEPKEY_FIRMWARE_NEAR_SWAP_H
#define KEEPKEY_FIRMWARE_NEAR_SWAP_H

#include <stdbool.h>
#include <stdint.h>
typedef struct _NearSwapOrder NearSwapOrder;

typedef enum {
  NEAR_EVM,
  NEAR_UTXO,
  NEAR_SOL,
  NEAR_XRP,
  NEAR_TRX,
  NEAR_TON
} NearKind;

typedef struct {
  const char* prefix;
  const char* network;
  const char* coin;
  const char* symbol;
  uint8_t decimals;
  NearKind kind;
} NearChain;

/* Exactly the data retained in the contact slot between requests. */
typedef struct {
  const NearChain* source;
  char address[256];
  char send[209]; /* 78 digits, point, space, 128-byte id and NUL */
} NearDeposit;

typedef struct {
  NearDeposit deposit;
  const NearChain* destination;
  char recipient[256], refund[256], minimum[209];
} NearOrder;

bool near_swap_verify(const NearSwapOrder* msg, NearOrder* order);
bool near_swap_evm_address(const char* text, uint8_t out[20]);
bool near_swap_review(const NearOrder* order, const char* payout,
                      const char* refund);
bool near_swap_confirm(const NearDeposit* deposit);
#endif
