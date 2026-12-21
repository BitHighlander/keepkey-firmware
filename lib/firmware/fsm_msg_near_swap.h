#include "keepkey/firmware/near_swap.h"

#define NEAR_NAME_SIZE 64
#define NEAR_MAX_ADDRESS_INDEX 1000000 /* as for change in signing.c */

/* Only the specific single-key purposes supported by GetAddress. Its
 * path_mismatched also admits unknown purposes for manual review. */
static bool near_standard_path(const NearChain* chain, const uint32_t* path,
                               size_t count, InputScriptType script,
                               char name[NEAR_NAME_SIZE]) {
  const uint32_t hard = 0x80000000;
  if (!chain || count < 3 || !(path[2] & hard)) return false;
  if (chain->kind != NEAR_UTXO &&
      (script != InputScriptType_SPENDADDRESS || path[0] != hard + 44))
    return false;
  switch (chain->kind) {
    case NEAR_SOL:
      /* One key per account name: the form Desktop uses. */
      if (path[1] != hard + 501 || count != 4 || path[3] != hard) return false;
      break;
    case NEAR_TRX:
      return tron_pathLabel(name, NEAR_NAME_SIZE, path, count);
    case NEAR_TON:
      if (path[1] != hard + 607 || count != 3) return false;
      /* ton_pathLabel reserves account names for the six-component path. */
      return bip32_path_to_string(name, NEAR_NAME_SIZE, path, count);
    case NEAR_XRP:
    case NEAR_EVM:
      if (path[1] != hard + (chain->kind == NEAR_EVM ? 60 : 144) ||
          count != 5 || path[3] || path[4])
        return false;
      break;
    case NEAR_UTXO: {
      const CoinInfo* coin = coinByName(chain->coin);
      if (!coin) return false;
      if (path[0] == hard + 32) {
        if (count != 3 || path[1] != hard + 133 ||
            strcmp(chain->coin, "Zcash") ||
            script != InputScriptType_SPENDADDRESS)
          return false;
        break;
      }
      if (count != 5 || path[3] > 1 || path[4] > NEAR_MAX_ADDRESS_INDEX ||
          (path[0] != hard + 44 && path[0] != hard + 49 &&
           path[0] != hard + 84 && path[0] != hard + 86))
        return false;
      GetAddress request = {0};
      request.address_n_count = count;
      memcpy(request.address_n, path, count * sizeof(*path));
      request.script_type = script;
      if (path_mismatched(coin, &request)) return false;
      if (!path[3] && !path[4]) break;
      snprintf(name, NEAR_NAME_SIZE, "%s Account #%lu %s #%lu", chain->coin,
               (unsigned long)(path[2] - hard), path[3] ? "Change" : "Address",
               (unsigned long)path[4]);
      return true;
    }
  }
  snprintf(name, NEAR_NAME_SIZE, "%s Account #%lu", chain->coin,
           (unsigned long)(path[2] - hard));
  return true;
}

static bool near_own(const NearChain* chain, const char* address,
                     const uint32_t* path, size_t count, InputScriptType script,
                     char name[NEAR_NAME_SIZE], bool* failed) {
  if (!count) return true;
  if (!near_standard_path(chain, path, count, script, name)) return false;
  char derived[MAX_ADDR_SIZE];
  if (path[0] == 0x80000000 + 32) {
#if ZCASH_PRIVACY
    ZcashOrchardKeys keys;
    const uint8_t index[11] = {0};
    if (!storage_zcashOrchardKeys(path[2] & 0x7fffffff, true, &keys)) {
      memzero(&keys, sizeof(keys));
      fsm_sendFailure(FailureType_Failure_NotInitialized,
                      _("Orchard key derivation failed (seed unavailable?)"));
      layoutHome();
      *failed = true;
      return false;
    }
    bool ok = zcash_orchard_derive_unified_address(&keys, index, "u", derived,
                                                   sizeof(derived));
    memzero(&keys, sizeof(keys));
    return ok && !strcmp(address, derived);
#else
    return false;
#endif
  }
  const char* curve = chain->kind == NEAR_SOL || chain->kind == NEAR_TON
                          ? ED25519_NAME
                          : SECP256K1_NAME;
  HDNode* node = fsm_getDerivedNode(curve, path, count, NULL);
  if (!node) {
    *failed = true;
    return false;
  }
  hdnode_fill_public_key(node);
  switch (chain->kind) {
    case NEAR_EVM: {
      uint8_t a[20], b[20];
      return near_swap_evm_address(address, a) &&
             hdnode_get_ethereum_pubkeyhash(node, b) && !memcmp(a, b, 20);
    }
    case NEAR_TON: {
      char raw[TON_RAW_ADDRESS_MAX_LEN], expected[70];
      return ton_get_address(node->public_key + 1, true, false, 0, derived,
                             sizeof(derived), raw, sizeof(raw)) &&
             ton_contact_address(address, expected) && !strcmp(raw, expected);
    }
    case NEAR_SOL: {
      size_t len = sizeof(derived);
      if (!solana_base58_encode(node->public_key + 1, 32, derived, &len))
        return false;
      break;
    }
    case NEAR_TRX:
      if (!tron_getAddress(node->public_key, derived, sizeof(derived)))
        return false;
      break;
    case NEAR_XRP:
      if (!ripple_getAddress(node->public_key, derived)) return false;
      break;
    case NEAR_UTXO: {
      const CoinInfo* coin = coinByName(chain->coin);
      if (!compute_address(coin, script, node, false, NULL, derived))
        return false;
      if (coin->has_cashaddr_prefix && !strchr(address, ':')) {
        const char* colon = strchr(derived, ':');
        return colon && !strcmp(colon + 1, address);
      }
      break;
    }
  }
  return !strcmp(address, derived);
}

void fsm_msgNearSwapOrder(NearSwapOrder* msg) {
  CHECK_INITIALIZED
  CHECK_PIN
  NearOrder order = {0};
  char payout[NEAR_NAME_SIZE], refund[NEAR_NAME_SIZE];
  bool failed = false;
  bool valid = near_swap_verify(msg, &order) &&
               near_own(order.destination, order.recipient,
                        msg->payout_address_n, msg->payout_address_n_count,
                        msg->payout_script_type, payout, &failed) &&
               near_own(order.deposit.source, order.refund,
                        msg->refund_address_n, msg->refund_address_n_count,
                        msg->refund_script_type, refund, &failed);
  fsm_clearDerivedNode();
  if (failed) return;
  if (!valid)
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    "Invalid 1Click order or path");
  else if (!near_swap_review(&order,
                             msg->payout_address_n_count ? payout : NULL,
                             msg->refund_address_n_count ? refund : NULL) ||
           near_interrupted || msg_handler_rejected() || reset_msg_stack)
    fsm_sendFailure(FailureType_Failure_ActionCancelled, "Order cancelled");
  else {
    RESP_INIT(Success);
    contact_book_store_order(&order.deposit);
    step_reply(MessageType_MessageType_Success, resp);
  }
  layoutHome();
}
