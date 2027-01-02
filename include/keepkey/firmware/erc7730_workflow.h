#ifndef KEEPKEY_FIRMWARE_ERC7730_WORKFLOW_H
#define KEEPKEY_FIRMWARE_ERC7730_WORKFLOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "keepkey/firmware/erc7730_abi_stream.h"
#include "keepkey/firmware/erc7730_capabilities.h"
#include "keepkey/firmware/erc7730_format.h"
#include "keepkey/firmware/erc7730_program.h"
#include "keepkey/firmware/erc7730_settle.h"
#include "keepkey/firmware/erc7730_tx.h"
#include "keepkey/firmware/safe_batch.h"
#include "trezor/crypto/sha2.h"

typedef enum {
  ERC7730_WORKFLOW_IDLE = 0,
  ERC7730_WORKFLOW_REPLAY,
  ERC7730_WORKFLOW_SELECT,
  ERC7730_WORKFLOW_READY,
  ERC7730_WORKFLOW_CALLDATA,
  ERC7730_WORKFLOW_TYPED_DATA,
  ERC7730_WORKFLOW_COMPLETE,
  ERC7730_WORKFLOW_FAILED,
  ERC7730_WORKFLOW_FETCH, /* streaming a definition into the preload slot */
} Erc7730WorkflowPhase;

typedef enum {
  ERC7730_SELECTION_NONE = 0,
  ERC7730_SELECTION_DISPLAY,
  ERC7730_SELECTION_STRING,
  ERC7730_SELECTION_FORMATTER,
  ERC7730_SELECTION_PATH,
  ERC7730_SELECTION_LITERAL,
} Erc7730SelectionKind;

typedef enum {
  ERC7730_DISPLAY_NONE = 0,
  ERC7730_DISPLAY_INTENT_STRING,
  ERC7730_DISPLAY_INSTRUCTION,
  ERC7730_DISPLAY_LABEL,
  ERC7730_DISPLAY_FORMATTER,
  ERC7730_DISPLAY_PATH,
  ERC7730_DISPLAY_DOMAIN_STRING,
  ERC7730_DISPLAY_ARG_LITERAL,  /* a literal argument or literal path */
  ERC7730_DISPLAY_ARG_STRING,   /* the string a raw literal refers to */
  ERC7730_DISPLAY_ARG_ALIAS,    /* one native-asset alias address */
  ERC7730_DISPLAY_ARG_MESSAGE,  /* the field's string: message, date
                                   encoding, unit base or enum label */
  ERC7730_DISPLAY_ARG_ENUM_KEY, /* one enum entry's key */
  ERC7730_DISPLAY_ITERATION,    /* the array an iteration walks */
} Erc7730DisplayStage;

/* An outer allowance call (approve(), increaseAllowance() or
 * increaseApproval(), ethereum_isAllowanceSelector()): the facts the top-level
 * allowance policy (ethereum.c) reads, taken from the arguments of the first
 * calldata pass, which fixes the digest every later pass and the signature must
 * match.
 */
#define ERC7730_ALLOWANCE_CALL 1u    /* the selector, with both words */
#define ERC7730_ALLOWANCE_DIRTY 2u   /* the spender word has high bytes */
#define ERC7730_ALLOWANCE_CHECKED 8u /* the policy ran, before any screen */

/* The longest suffix the review shows byte for byte (a power of two); a
 * longer one cannot be clear-signed. */
#define ERC7730_SUFFIX_SHOWN_MAX 128u

/* The most arguments an executable formatter carries (tokenAmount: value,
 * token, threshold, message, aliases). */
#define ERC7730_FIELD_MAX_ARGUMENTS 5u

/* One field's formatter arguments, resolved one at a time: each may need its
 * own definition replay or calldata pass. Only what a later argument or the
 * final screen needs is kept. */
typedef struct {
  Erc7730FormatterArgument arguments[ERC7730_FIELD_MAX_ARGUMENTS];
  uint8_t kind;
  uint8_t argument_count;
  uint8_t next_argument;
  uint8_t pending_role;
  /* The role-1 word, for every kind but raw/addressName. For an embedded
   * call (kind 13) the role-17 native value: its role-1 argument is the
   * located inner calldata, kept in inner_*. */
  uint8_t value[32];
  /* tokenAmount token, nftName collection, embedded-call callee (role 15). */
  uint8_t address[20];
  union {
    /* On the validating outer pass, or while resolving an embedded call,
     * no enum list or alias list is live. */
    uint8_t approval_amount[32];
    union {
      uint16_t aliases[ERC7730_CAP_ALIAS_SET_MAX];    /* tokenAmount */
      uint16_t enum_entries[ERC7730_CAP_ENUM_MAX][2]; /* enum: key, label */
    } list;
  };
  uint16_t text; /* the one string an argument names, fetched last */
  /* embedded calldata: the inner bytes as located (never copied), and whose
   * authority the inner call runs with */
  uint32_t inner_length;
  uint32_t inner_offset; /* of the payload within the outer arguments */
  uint8_t inner_selector[4];
  uint8_t inner_selector_length;
  uint8_t spender[20];
  /* of an inner approval; for an inner ERC-20 transfer() its recipient, with
   * the amount in approval_amount */
  uint8_t approve_spender[20];
  /* The inner call is exactly an ERC-20 transfer() or approve() whose two
   * words are approve_spender and approval_amount. */
  bool token_words;
  bool has_inner;
  bool has_spender;
  bool from_safe; /* Device bound this sender to a Safe execution. */
  uint8_t flags;  /* the formatter's ERC7730_FORMATTER_FLAG_* */
  uint8_t list_count;
  uint8_t list_next;
  uint8_t value_class;
  uint8_t decimals;
  bool has_value;
  bool has_address;
  bool has_text;
  bool token_native;
  bool threshold_reached;
} Erc7730Field;

/* An embedded call nests at most this many levels below the transaction
 * (7.17): a Safe or a factory calling a contract that makes a call of its
 * own. A field that embeds a call at the deepest level is refused. */
#define ERC7730_EMBED_MAX_DEPTH 2u

/* At most this many embedded calls, at every level together, are reviewed in
 * one transaction or message (a Safe batch's calls count one each). One more
 * is refused, as a call with no definition is: the review fails closed and the
 * host may resend without definitions for the ordinary review of unverified
 * data (NOT VERIFIED with AdvancedMode off). */
#define ERC7730_EMBED_MAX_CALLS 64u

/* What a level keeps while a deeper embedded call is reviewed, to resume
 * after it: its definition (fetched again by id), the instruction that held
 * the call and the iteration it was in. */
typedef struct {
  uint8_t definition_id[32];
  uint16_t resume;
  uint16_t iteration_begin;
  uint16_t iteration_end;
  uint8_t iteration_index;
  uint8_t iteration_count;
  uint8_t tier; /* the lowest tier of this level and every level above it */
  bool iterating;
  bool identity_confirmed;
  bool intent_confirmed;
  bool safe_delegatecall;
  bool safe_reviewed;
  bool from_safe;
} Erc7730EmbedFrame;

/* ... and a level below the transaction, its window into the outer
 * arguments and its containers. */
typedef struct {
  uint32_t inner_offset;
  uint32_t inner_length;
  uint8_t to[20];
  uint8_t value[32];
  uint8_t from[20];
} Erc7730EmbedContext;

/* The workflow owns every pointer-bearing interpreter object. No pointer into
 * a protobuf transport buffer survives a handler return. */
typedef struct {
  union {
    /* Only for native PackedUserOperation with no definition. The phase
     * stays idle, and the stream clears this memory on every exit. */
    uint8_t account_call[3072];
    struct {
      Erc7730CatalogIdentity identity;
      Erc7730TxContinuation continuation;
      SafeBatch safe_batch; /* the MultiSend being reviewed, call by call */
      Erc7730ProgramLoader loader;
      union {
        Erc7730ProgramDisplay display;
        Erc7730ProgramString string;
        Erc7730ProgramFormatter formatter;
        Erc7730ProgramPath path;
        Erc7730ProgramLiteral literal;
      } selection;
      /* Display materialization precedes calldata streaming, so the two pieces
       * of state never coexist. Overlay the two-byte formatter cursor with the
       * much larger stream state instead of spending permanent SRAM on both. */
      union {
        Erc7730AbiStream calldata;
        uint16_t current_formatter;
      };
      char intent[ERC7730_PROGRAM_MAX_STRING_LENGTH + 1u];
      char label[ERC7730_PROGRAM_MAX_STRING_LENGTH + 1u];
    };
  };
  uint16_t display_index;
  uint8_t domain_field;
  uint8_t phase;
  Erc7730Field field;
  /* Nonzero while showing part intent_part of intent_parts of the
   * interpolated intent; such a part has no label. */
  uint8_t intent_part;
  uint8_t intent_parts;
  bool intent_value; /* the part is a device-formatted value, not text */
  /* An iteration (display opcodes 7..8) in progress: its instructions, and
   * the element its "every element" path steps are bound to. */
  uint16_t iteration_begin;
  uint16_t iteration_end;
  uint8_t iteration_index;
  uint8_t iteration_count;
  bool iterating;
  /* Embedded calls (Phase E2; 7.17: nested up to ERC7730_EMBED_MAX_DEPTH
   * and inside iterations). While depth is d >= 1 the level-d definition
   * occupies the preload slot and the loader, and every calldata pass still
   * replays the whole outer calldata against the reviewed digest, feeding
   * only the level-d call's bytes to the ABI stream. frames[d - 1] keeps the
   * level above, restored afterwards from its definition id. */
  uint32_t inner_offset; /* level-d call payload within the outer arguments */
  uint32_t inner_length;
  uint32_t outer_total;    /* outer argument bytes per pass */
  uint32_t outer_received; /* ... received so far in this pass */
  uint32_t fetch_offset;
  uint32_t fetch_total;
  Erc7730EmbedFrame frames[ERC7730_EMBED_MAX_DEPTH];
  Erc7730EmbedContext contexts[ERC7730_EMBED_MAX_DEPTH - 1u]; /* levels 1.. */
  /* The signed transaction's `to`: the contract running a level 0 call. A
   * blank-address definition's identity holds no address. */
  uint8_t tx_to[20];
  /* The level-d call's own containers: @.to (callee), @.value, @.from.
   * At an EIP-712 root, inner_to instead holds the verifyingContract the
   * definition is bound to. Nested calls use their own callee and authority. */
  uint8_t inner_to[20];
  uint8_t inner_value[32];
  uint8_t inner_from[20];
  uint8_t depth;
  uint8_t embedded_calls; /* reached so far, ERC7730_EMBED_MAX_CALLS at most */
  uint8_t fetch_depth;    /* the level whose definition is being fetched */
  uint8_t review_tier;    /* the lowest tier of every definition loaded */
  bool root_signed;       /* every definition loaded is root_signed */
  bool resuming;          /* a level restarts after its inner call */
  /* Inner definition refused: the embedded field is refused. */
  bool inner_refused;
  /* The level-d call is a Safe exec whose operation word is not 0 (CALL):
   * its embedded call is a delegatecall, run as the Safe. */
  bool safe_delegatecall;
  bool safe_pays;     /* a signed refund or setup payment: refused */
  bool safe_reviewed; /* this level showed the call it runs as the Safe */
  /* A level-d setup()'s module call, as its calldata pass reads it: `to`,
   * the offset of `data` within setup()'s arguments, data's length and first
   * 36 bytes (UINT32_MAX: a word above 32 bits). An exec level keeps its
   * `to`, the offset of its `data` and its value word here. */
  uint8_t safe_module_to[20];
  uint8_t safe_module_call[36];
  uint32_t safe_module_at;
  uint32_t safe_module_length;
  /* A field whose value the definition states equals the transaction's
   * native value (ERC7730_FORMATTER_FLAG_TX_VALUE) matched it and was shown,
   * at the top level of a certified review. */
  bool value_bound;
  uint8_t selection_kind : 4;
  uint8_t display_stage : 4;
  bool typed_data;
  /* The signed request is EIP-712 even while a nested calldata definition
   * is loaded. Inner ABI passes replay SafeTx.data through the typed-data
   * walker; their full domain/message digest must match the outer review. */
  bool typed_root;
  uint32_t typed_length;
  uint16_t batch_index;
  bool batch_active;
  uint8_t batch_depth;     /* the level whose field is that batch */
  bool calldata_validated; /* the first, validating calldata pass is done */
  bool intent_confirmed;
  bool identity_confirmed;
  SHA256_CTX calldata_hash;
  uint8_t reviewed_digest[32];
  bool reviewed_digest_set;
  bool signing_pass;
  uint8_t allowance; /* ERC7730_ALLOWANCE_* */
  uint8_t allowance_spender[20];
  /* Bytes after the outer call's arguments, which its definition allows
   * (identity.trailing_data); the same in every pass. */
  uint32_t suffix_length;
  union {
    /* Calldata: the outer call's last bytes, which hold a suffix the review
     * shows. */
    uint8_t suffix_tail[ERC7730_SUFFIX_SHOWN_MAX];
    /* Typed data under ERC7730_PROGRAM_FLAG_SETTLEMENT: what the order pays
     * the signer, kept as its fields are shown. */
    Erc7730Settle settle;
  };
} Erc7730Workflow;

/* One Ethereum workflow exists at a time. Keeping ownership here ensures FSM
 * definition replies and ethereum.c calldata chunks operate on the same state.
 */
Erc7730Workflow* erc7730_workflow_state(void);

bool erc7730_workflow_begin(Erc7730Workflow* workflow,
                            const Erc7730CatalogIdentity* identity,
                            const EthereumSignTx* tx);
bool erc7730_workflow_begin_eip712(Erc7730Workflow* workflow,
                                   const Erc7730CatalogIdentity* identity);
bool erc7730_workflow_waiting(const Erc7730Workflow* workflow,
                              uint8_t definition_id[32], uint32_t* offset,
                              uint32_t* total_length);
Erc7730CatalogResult erc7730_workflow_replay_feed(
    Erc7730Workflow* workflow, const EthereumClearSignDefinitionChunk* chunk,
    bool* complete);
bool erc7730_workflow_select_display(Erc7730Workflow* workflow,
                                     uint16_t instruction_index);
bool erc7730_workflow_select_string(Erc7730Workflow* workflow,
                                    uint16_t string_index);
bool erc7730_workflow_select_formatter(Erc7730Workflow* workflow,
                                       uint16_t formatter_index);
bool erc7730_workflow_select_path(Erc7730Workflow* workflow,
                                  uint16_t path_index);
bool erc7730_workflow_select_literal(Erc7730Workflow* workflow,
                                     uint16_t literal_index);
Erc7730CatalogResult erc7730_workflow_selection_feed(
    Erc7730Workflow* workflow, const EthereumClearSignDefinitionChunk* chunk,
    bool* complete);
bool erc7730_workflow_selected_display(const Erc7730Workflow* workflow,
                                       Erc7730DisplayInstruction* instruction,
                                       uint16_t* instruction_count);
bool erc7730_workflow_selected_string(const Erc7730Workflow* workflow,
                                      const char** value, size_t* value_len);
bool erc7730_workflow_selected_formatter(const Erc7730Workflow* workflow,
                                         Erc7730Formatter* formatter);
bool erc7730_workflow_selected_path(const Erc7730Workflow* workflow,
                                    Erc7730Path* path);
bool erc7730_workflow_restore_and_start_calldata(Erc7730Workflow* workflow,
                                                 EthereumSignTx* tx);
bool erc7730_workflow_restore_and_start_capture(Erc7730Workflow* workflow,
                                                EthereumSignTx* tx,
                                                const Erc7730Path* path);
/* Capture the element count of the array an iteration path walks (the path
 * without its final "every element" step). */
bool erc7730_workflow_restore_and_start_length(Erc7730Workflow* workflow,
                                               EthereumSignTx* tx,
                                               const Erc7730Path* path);
bool erc7730_workflow_start_eip712_capture(Erc7730Workflow* workflow,
                                           const Erc7730Path* path);
/* Typed data: capture the element count of the array an iteration path walks,
 * as erc7730_workflow_restore_and_start_length does for calldata. */
bool erc7730_workflow_start_eip712_length(Erc7730Workflow* workflow,
                                          const Erc7730Path* path);
bool erc7730_workflow_start_typed_inner(Erc7730Workflow* workflow,
                                        const Erc7730Path* path, bool length);
bool erc7730_workflow_safe_batch_call(Erc7730Workflow* workflow);
bool erc7730_safe_exec_selector(const uint8_t selector[4]);
bool erc7730_workflow_safe_exec_field(Erc7730Workflow* workflow);
bool erc7730_workflow_safe_unshown(const Erc7730Workflow* workflow);
/* One typed-data value ack. A value too long for one ack arrives in chunks
 * under the same member path: whole_len is the whole value's length, and
 * continuation marks every ack after the first. */
bool erc7730_workflow_eip712_observe(Erc7730Workflow* workflow,
                                     const uint32_t* member_path,
                                     size_t member_path_count,
                                     const uint8_t* value, size_t value_len,
                                     size_t whole_len, bool continuation);
bool erc7730_workflow_eip712_finish(Erc7730Workflow* workflow);
bool erc7730_workflow_eip712_commit(Erc7730Workflow* workflow,
                                    const uint8_t domain[32],
                                    const uint8_t message[32]);
bool erc7730_workflow_restore_complete(const Erc7730Workflow* workflow,
                                       EthereumSignTx* tx);
bool erc7730_workflow_start_signing(Erc7730Workflow* workflow,
                                    EthereumSignTx* tx);
Erc7730AbiResult erc7730_workflow_calldata_feed(Erc7730Workflow* workflow,
                                                const uint8_t* data,
                                                size_t data_len);
Erc7730AbiResult erc7730_workflow_calldata_finish(Erc7730Workflow* workflow);
bool erc7730_workflow_active(const Erc7730Workflow* workflow);
bool erc7730_workflow_complete(const Erc7730Workflow* workflow);
bool erc7730_workflow_calldata_waiting(const Erc7730Workflow* workflow,
                                       size_t* remaining);
const Erc7730CatalogIdentity* erc7730_workflow_identity(
    const Erc7730Workflow* workflow);
/* The signing pass of an allowance call (ethereum_isAllowanceSelector()) whose
 * allowance policy already ran on the reviewed arguments:
 * ethereum_signing_init(), which receives only the selector, need not refuse it
 * for lacking them. */
bool erc7730_workflow_allowance_checked(const Erc7730Workflow* workflow);
/* The suffix of the pass just finished, which matched the reviewed digest,
 * into `out`; 0 when there is none or it exceeds ERC7730_SUFFIX_SHOWN_MAX. */
size_t erc7730_workflow_suffix(const Erc7730Workflow* workflow,
                               uint8_t out[ERC7730_SUFFIX_SHOWN_MAX]);
/* The tier the provenance screen shows. An inner definition is never shown
 * as more trusted than the outer definition that led to it. */
uint8_t erc7730_workflow_tier(const Erc7730Workflow* workflow);
/* An approve() whose definition shows the second word only as an ERC-721
 * token id grants one token, not an UNLIMITED allowance. The device cannot
 * tell an ERC-721 contract from an ERC-20 one, so only a KeepKey-certified
 * definition may make that claim; a runtime one is annotation only. */
bool erc7730_workflow_token_id_exempt(const Erc7730Workflow* workflow);
/* Only the four exact standard lengths. A selector alone is insufficient. */
bool erc7730_workflow_vault(const Erc7730Workflow* workflow);
/* Every definition this review loaded is KeepKey-certified (D-007). */
bool erc7730_workflow_certified(const Erc7730Workflow* workflow);
bool erc7730_workflow_preserve_selected_string(Erc7730Workflow* workflow,
                                               bool intent);
bool erc7730_workflow_format_captured_raw(const Erc7730Workflow* workflow,
                                          char* output, size_t output_size);
bool erc7730_workflow_advance_display(Erc7730Workflow* workflow);
/* Begin resolving the arguments of a selected, executable formatter. */
bool erc7730_workflow_field_begin(Erc7730Workflow* workflow,
                                  const Erc7730Formatter* formatter);
/* The class and bytes of the value just captured from calldata or typed data.
 */
bool erc7730_workflow_captured(const Erc7730Workflow* workflow,
                               Erc7730AbiCapture* capture, uint8_t* cls);
/* Record the value of the pending argument of a multi-argument formatter.
 * Values of the wrong class are refused, as the preload verifier already
 * refused them. */
bool erc7730_workflow_field_value(Erc7730Workflow* workflow, uint8_t cls,
                                  const uint8_t* value, size_t value_len);
/* Phase E2. Begin fetching the definition of the located embedded call
 * (depth + 1), or the level above again after it (depth - 1). */
bool erc7730_workflow_begin_fetch(Erc7730Workflow* workflow, uint8_t depth);
/* Whether the field's located inner call may be fetched and clear-signed:
 * a whole-word call with a selector, a callee, and a level left below. */
bool erc7730_workflow_inner_fetchable(const Erc7730Workflow* workflow);
/* Count one more embedded call of the review: false past
 * ERC7730_EMBED_MAX_CALLS, which ends the review. */
bool erc7730_workflow_count_embedded(Erc7730Workflow* workflow);
/* The located inner call is a whole ERC-20 transfer(address,uint256) or
 * approve(address,uint256) with a clean address word, that the device reads
 * itself (native parsing) when no definition describes it. Never a Safe
 * delegatecall. */
bool erc7730_workflow_inner_token_call(const Erc7730Workflow* workflow);
/* An embedded call with no data that the device describes completely
 * without a definition: no callee at all (the zero address, as a Safe's
 * setup() with no module), or a Safe exec that CALLs (operation 0) and so
 * only sends the native value. The value is part of the description: the
 * field must show it (amountPath), except for setup(), which moves none. */
bool erc7730_workflow_inner_empty_call(const Erc7730Workflow* workflow);
/* The level is a Safe setup() whose module call, read from its calldata, is
 * Safe{Wallet}'s own: Safe's SafeToL2Setup with setupToL2(Safe's SafeL2),
 * both pinned on the transaction's chain (eip712_safe_setup_to_l2). With
 * `field`, also that the embedded call it holds is exactly that call. */
bool erc7730_workflow_safe_setup_to_l2(const Erc7730Workflow* workflow,
                                       const Erc7730Field* field);
/* A TX_VALUE field: true when the value word equals this level's @.value.
 * At the top level of a review this binds the transaction's value to the
 * field (see erc7730_workflow_value_bound()). */
bool erc7730_workflow_field_matches_tx_value(Erc7730Workflow* workflow);
/* The signing pass of a KeepKey-certified calldata review that showed the
 * transaction's native value as a field it matched: the amount screen may
 * be skipped, the fee screen still states the value. */
bool erc7730_workflow_value_bound(const Erc7730Workflow* workflow);
/* Feed one fetched chunk. `none` is the host's "no such definition" reply. */
Erc7730CatalogResult erc7730_workflow_fetch_feed(
    Erc7730Workflow* workflow, const EthereumClearSignDefinitionChunk* chunk,
    bool* complete, bool* none);
/* The fetch completed: bind the inner definition to the embedded call and
 * start its program, or restore the outer one. */
bool erc7730_workflow_fetch_complete(Erc7730Workflow* workflow);
/* Record the embedded calldata a completed locate pass found. */
bool erc7730_workflow_field_embedded(Erc7730Workflow* workflow);
/* Return from a completed capture pass to program selection within the same
 * field, discarding the calldata stream. */
bool erc7730_workflow_resume_field(Erc7730Workflow* workflow);
/* Interpolated-intent parts counted by the last display selection. */
uint16_t erc7730_workflow_intent_parts(const Erc7730Workflow* workflow);
void erc7730_workflow_abort(Erc7730Workflow* workflow);

#endif
