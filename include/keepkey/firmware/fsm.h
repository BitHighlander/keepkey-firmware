/*
 * This file is part of the TREZOR project.
 *
 * Copyright (C) 2014 Pavol Rusnak <stick@satoshilabs.com>
 *
 * This library is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef FSM_H
#define FSM_H

#include "keepkey/transport/interface.h"
#include "keepkey/board/messages.h"

/* Scrub the function-static HDNode used by synchronous FSM derivations. */
void fsm_clearDerivedNode(void);
#if DEBUG_LINK
void fsm_test_seedDerivedNode(void);
bool fsm_test_derivedNodeIsZero(void);
void fsm_test_clearLastFailure(void);
FailureType fsm_test_lastFailureCode(void);
const char* fsm_test_lastFailureMessage(void);
/* The shared response arena that RESP_INIT() hands to handlers. */
uint8_t* fsm_test_responseArena(size_t* size);
/* Wipes routed through FSM_SCRUB() since the last clear, by buffer size, so a
 * test can tell that a function-local secret buffer was wiped. */
void fsm_test_recordScrub(size_t size);
void fsm_test_clearScrubs(void);
size_t fsm_test_scrubCount(size_t size);
/* memzero() of a whole array or object, observable by tests in DEBUG_LINK
 * builds. FSM_SCRUB takes an array; FSM_SCRUB_OBJ takes any lvalue. */
#define FSM_SCRUB(array)                 \
  do {                                   \
    memzero((array), sizeof(array));     \
    fsm_test_recordScrub(sizeof(array)); \
  } while (0)
#define FSM_SCRUB_OBJ(obj)             \
  do {                                 \
    memzero(&(obj), sizeof(obj));      \
    fsm_test_recordScrub(sizeof(obj)); \
  } while (0)
#else
#define FSM_SCRUB(array) memzero((array), sizeof(array))
#define FSM_SCRUB_OBJ(obj) memzero(&(obj), sizeof(obj))
#endif

#define RESP_INIT(TYPE)                                                    \
  TYPE* resp = (TYPE*)msg_resp;                                            \
  _Static_assert(sizeof(msg_resp) >= sizeof(TYPE), #TYPE " is too large"); \
  memset(resp, 0, sizeof(TYPE));

#define ENTROPY_BUF sizeof(((Entropy*)NULL)->entropy.bytes)

#define BTC_ADDRESS_SIZE 35
#define RAW_TX_ACK_VARINT_COUNT 4

#define STR(X) #X
#define VERSTR(X) STR(X)

void fsm_init(void);

/* End every in-flight workflow and scrub its volatile authorization/key
 * state. Call before any operation that clears or revokes a session. */
void fsm_abort_workflows(void);
/* Revoke only the empty-device RNG audit grant, without aborting workflows. */
void fsm_revoke_entropy_audit(void);
void fsm_abort_signing_workflows(void);
#if !BITCOIN_ONLY
/* Signer aborts can draw. Run outside USB reset callbacks, before reentry. */
void fsm_abort_interrupted_order(void);
#endif
/* True while a setup ceremony is armed or any signer waits for the host. */
bool fsm_workflowInProgress(void);

void fsm_sendSuccess(const char* text);

void fsm_sendFailure(FailureType code, const char* text);

void fsm_msgInitialize(Initialize* msg);
void fsm_msgGetFeatures(GetFeatures* msg);
void fsm_msgGetCoinTable(GetCoinTable* msg);
void fsm_msgPing(Ping* msg);
void fsm_msgChangePin(ChangePin* msg);
void fsm_msgSetPinFailureLimit(SetPinFailureLimit* msg);
void fsm_msgChangeWipeCode(ChangeWipeCode* msg);
void fsm_msgWipeDevice(WipeDevice* msg);
void fsm_msgFirmwareErase(FirmwareErase* msg);
void fsm_msgFirmwareUpload(FirmwareUpload* msg);
void fsm_msgGetEntropy(GetEntropy* msg);
void fsm_msgGetPublicKey(GetPublicKey* msg);
void fsm_msgLoadDevice(LoadDevice* msg);
void fsm_msgResetDevice(ResetDevice* msg);
void fsm_msgSignTx(SignTx* msg);
// void fsm_msgPinMatrixAck(PinMatrixAck *msg);
void fsm_msgCancel(Cancel* msg);
void fsm_msgTxAck(TxAck* msg);
void fsm_msgCipherKeyValue(CipherKeyValue* msg);
void fsm_msgClearSession(ClearSession* msg);
void fsm_msgApplySettings(ApplySettings* msg);
// void fsm_msgButtonAck(ButtonAck *msg);
void fsm_msgGetAddress(GetAddress* msg);
void fsm_msgEntropyAck(EntropyAck* msg);
void fsm_msgSignMessage(SignMessage* msg);
void fsm_msgVerifyMessage(VerifyMessage* msg);
void fsm_msgSignIdentity(SignIdentity* msg);
void fsm_msgEncryptMessage(EncryptMessage* msg);
void fsm_msgDecryptMessage(DecryptMessage* msg);
// void fsm_msgPassphraseAck(PassphraseAck *msg);
void fsm_msgRecoveryDevice(RecoveryDevice* msg);
void fsm_msgWordAck(WordAck* msg);

void fsm_msgCharacterAck(CharacterAck* msg);
void fsm_msgApplyPolicies(ApplyPolicies* msg);

// ethereum
void fsm_msgEthereumGetAddress(EthereumGetAddress* msg);
void fsm_msgEthereumSignTx(EthereumSignTx* msg);
void fsm_msgNearSwapOrder(NearSwapOrder* msg);
void fsm_msgEthereumTxAck(EthereumTxAck* msg);
void fsm_msgEthereumSignMessage(EthereumSignMessage* msg);
void fsm_msgEthereumVerifyMessage(const EthereumVerifyMessage* msg);
void fsm_msgEthereumSignTypedHash(const EthereumSignTypedHash* msg);
void fsm_msgEthereumSignTypedData(const EthereumSignTypedData* msg);
void fsm_msgEthereumTypedDataStructAck(const EthereumTypedDataStructAck* msg);
void fsm_msgEthereumTypedDataValueAck(const EthereumTypedDataValueAck* msg);
void fsm_msgEthereum712TypesValues(Ethereum712TypesValues* msg);
void fsm_msgEthereumTxMetadata(const EthereumTxMetadata* msg);
void fsm_msgEthereumClearSignDefinition(const EthereumClearSignDefinition* msg);
void fsm_msgEthereumClearSignDefinitionChunk(
    const EthereumClearSignDefinitionChunk* msg);
void fsm_msgLoadClearsignSigner(const LoadClearsignSigner* msg);

void fsm_msgClearsignAttestorGetPublicKey(
    const ClearsignAttestorGetPublicKey* msg);
void fsm_msgClearsignAttestorSign(const ClearsignAttestorSign* msg);

void fsm_msgNanoGetAddress(NanoGetAddress* msg);
void fsm_msgNanoSignTx(NanoSignTx* msg);

/// Modifies the RippleSignTx, setting the flag to indicate
/// that the ECDSA sig is canonical.
void fsm_msgRippleSignTx(RippleSignTx* msg);
void fsm_msgRippleGetAddress(const RippleGetAddress* msg);

void fsm_msgCosmosGetAddress(const CosmosGetAddress* msg);
void fsm_msgCosmosSignTx(const CosmosSignTx* msg);
void fsm_msgCosmosMsgAck(const CosmosMsgAck* msg);

void fsm_msgOsmosisGetAddress(const OsmosisGetAddress* msg);
void fsm_msgOsmosisSignTx(const OsmosisSignTx* msg);
void fsm_msgOsmosisMsgAck(const OsmosisMsgAck* msg);

void fsm_msgThorchainGetAddress(const ThorchainGetAddress* msg);
void fsm_msgThorchainSignTx(const ThorchainSignTx* msg);
void fsm_msgThorchainMsgAck(const ThorchainMsgAck* msg);

void fsm_msgMayachainGetAddress(const MayachainGetAddress* msg);
void fsm_msgMayachainSignTx(const MayachainSignTx* msg);
void fsm_msgMayachainMsgAck(const MayachainMsgAck* msg);

void fsm_msgTronGetAddress(const TronGetAddress* msg);
void fsm_msgTronSignTx(TronSignTx* msg);
void fsm_msgTronSignMessage(TronSignMessage* msg);
void fsm_msgTronVerifyMessage(const TronVerifyMessage* msg);
void fsm_msgTronSignTypedHash(const TronSignTypedHash* msg);
void fsm_msgTonGetAddress(const TonGetAddress* msg);
void fsm_msgTonSignTx(TonSignTx* msg);
void fsm_msgTonSignMessage(const TonSignMessage* msg);
void fsm_msgSolanaGetAddress(const SolanaGetAddress* msg);
void fsm_msgSolanaSignTx(const SolanaSignTx* msg);
void fsm_msgSolanaReviewStart(const SolanaReviewStart* msg);
void fsm_msgSolanaReviewFinish(const SolanaReviewFinish* msg);
void fsm_msgSolanaSignMessage(const SolanaSignMessage* msg);
void fsm_msgSolanaSignOffchainMessage(const SolanaSignOffchainMessage* msg);

#if MONERO_SIGNING
void fsm_msgMoneroGetAddress(const MoneroGetAddress* msg);
void fsm_msgMoneroGetWatchKey(const MoneroGetWatchKey* msg);
void fsm_msgMoneroKeyImageExportInit(
    const MoneroKeyImageExportInitRequest* msg);
void fsm_msgMoneroKeyImageSyncStep(const MoneroKeyImageSyncStepRequest* msg);
void fsm_msgMoneroKeyImageSyncFinal(const MoneroKeyImageSyncFinalRequest* msg);
void fsm_msgMoneroTxInit(const MoneroTxInitRequest* msg);
void fsm_msgMoneroTxSetInput(const MoneroTxSetInputRequest* msg);
void fsm_msgMoneroTxInputVini(const MoneroTxInputViniRequest* msg);
void fsm_msgMoneroTxAllInputsSet(const MoneroTxAllInputsSetRequest* msg);
void fsm_msgMoneroTxSetOutput(const MoneroTxSetOutputRequest* msg);
void fsm_msgMoneroTxAllOutSet(const MoneroTxAllOutSetRequest* msg);
void fsm_msgMoneroTxSignInput(const MoneroTxSignInputRequest* msg);
void fsm_msgMoneroTxFinal(const MoneroTxFinalRequest* msg);
#endif
#if ZCASH_PRIVACY
void fsm_msgZcashSignPCZT(const ZcashSignPCZT* msg);
void fsm_msgZcashPCZTAction(const ZcashPCZTAction* msg);
void fsm_msgZcashGetOrchardFVK(const ZcashGetOrchardFVK* msg);
void fsm_msgZcashTransparentOutput(const ZcashTransparentOutput* msg);
void fsm_msgZcashTransparentInput(const ZcashTransparentInput* msg);
void fsm_msgZcashDisplayAddress(const ZcashDisplayAddress* msg);
#endif
void fsm_msgHiveGetPublicKey(const HiveGetPublicKey* msg);
void fsm_msgHiveGetPublicKeys(const HiveGetPublicKeys* msg);
void fsm_msgHiveSignTx(const HiveSignTx* msg);
void fsm_msgHiveSignAccountCreate(const HiveSignAccountCreate* msg);
void fsm_msgHiveSignAccountUpdate(const HiveSignAccountUpdate* msg);
void fsm_msgHiveSignMessage(const HiveSignMessage* msg);
void fsm_msgHiveSignOperations(const HiveSignOperations* msg);

#if DEBUG_LINK
// void fsm_msgDebugLinkDecision(DebugLinkDecision *msg);
void fsm_msgDebugLinkGetState(DebugLinkGetState* msg);
void fsm_msgDebugLinkStop(DebugLinkStop* msg);
#endif

void fsm_msgDebugLinkFlashDump(DebugLinkFlashDump* msg);
void fsm_msgFlashWrite(FlashWrite* msg);
void fsm_msgFlashHash(FlashHash* msg);
void fsm_msgSoftReset(SoftReset* msg);

void fsm_msgGetBip85Mnemonic(const GetBip85Mnemonic* msg);

#endif
