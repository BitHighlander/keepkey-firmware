#include "keepkey/firmware/erc7730_workflow.h"

#include <string.h>

#include "keepkey/firmware/eip712_stream.h"
#include "keepkey/firmware/erc7730_capabilities.h"
#include "keepkey/firmware/ethereum.h"
#include "keepkey/firmware/safe_review.h"
#include "keepkey/firmware/signed_metadata.h"
#include "keepkey/firmware/uniswap_v3_path.h"
#include "trezor/crypto/memzero.h"

static Erc7730Workflow active_workflow;

Erc7730Workflow* erc7730_workflow_state(void) { return &active_workflow; }

static void fail(Erc7730Workflow* workflow) {
  if (!workflow) return;
  erc7730_catalog_clear_preload();
  erc7730_tx_continuation_clear(&workflow->continuation);
  erc7730_program_loader_clear(&workflow->loader);
  erc7730_abi_stream_clear(&workflow->calldata);
  memzero(&workflow->identity, sizeof(workflow->identity));
  memzero(&workflow->calldata_hash, sizeof(workflow->calldata_hash));
  memzero(workflow->reviewed_digest, sizeof(workflow->reviewed_digest));
  workflow->reviewed_digest_set = false;
  workflow->phase = ERC7730_WORKFLOW_FAILED;
}

static bool begin_replay(Erc7730Workflow* workflow,
                         const Erc7730CatalogIdentity* identity) {
  memcpy(&workflow->identity, identity, sizeof(*identity));
  uint8_t definition_id[32];
  uint32_t total_length = 0;
  if (!erc7730_catalog_preloaded_replay_begin(definition_id, &total_length) ||
      memcmp(definition_id, identity->definition_id, 32) != 0 ||
      total_length != identity->envelope_length) {
    memzero(definition_id, sizeof(definition_id));
    fail(workflow);
    return false;
  }
  memzero(definition_id, sizeof(definition_id));
  erc7730_program_loader_begin(&workflow->loader, identity->program_length);
  if (workflow->loader.failed) {
    fail(workflow);
    return false;
  }
  workflow->phase = ERC7730_WORKFLOW_REPLAY;
  /* A replay loads a whole program; no selection is pending (after an
   * embedded call's fetch the last one belonged to the other program). */
  workflow->selection_kind = ERC7730_SELECTION_NONE;
  return true;
}

bool erc7730_workflow_begin(Erc7730Workflow* workflow,
                            const Erc7730CatalogIdentity* identity,
                            const EthereumSignTx* tx) {
  if (!workflow || !identity || !tx) return false;
  memzero(workflow, sizeof(*workflow));
  if (identity->kind != ERC7730_DEFINITION_CALLDATA ||
      !erc7730_tx_continuation_capture(&workflow->continuation, tx)) {
    fail(workflow);
    return false;
  }
  workflow->review_tier = identity->tier;
  workflow->root_signed = identity->root_signed;
  memcpy(workflow->tx_to, tx->to.bytes, 20);
  if (ethereum_isAllowanceSelector(tx->data_initial_chunk.bytes, 4)) {
    if (tx->data_length < 68) {
      fail(workflow);
      return false;
    }
    workflow->allowance = ERC7730_ALLOWANCE_CALL;
  }
  return begin_replay(workflow, identity);
}

bool erc7730_workflow_begin_eip712(Erc7730Workflow* workflow,
                                   const Erc7730CatalogIdentity* identity) {
  if (!workflow || !identity) return false;
  memzero(workflow, sizeof(*workflow));
  if (identity->kind != ERC7730_DEFINITION_EIP712) {
    fail(workflow);
    return false;
  }
  workflow->typed_data = true;
  workflow->typed_root = true;
  workflow->review_tier = identity->tier;
  workflow->root_signed = identity->root_signed;
  if (!begin_replay(workflow, identity)) return false;
  /* The definition applies only at a signed deployment on the typed data's
   * own chain; the loader refuses the replay unless one lists it. */
  Eip712DomainFacts facts;
  const bool bound =
      eip712_stream_domain_facts(&facts) && facts.has_chain_id &&
      facts.has_verifying_contract && facts.chain_id == identity->chain_id &&
      erc7730_program_loader_require_deployment(
          &workflow->loader, facts.chain_id, facts.verifying_contract);
  /* Typed data's @.to: the deployment just bound. */
  if (bound) memcpy(workflow->inner_to, facts.verifying_contract, 20);
  memzero(&facts, sizeof(facts));
  if (!bound) {
    fail(workflow);
    return false;
  }
  return true;
}

bool erc7730_workflow_waiting(const Erc7730Workflow* workflow,
                              uint8_t definition_id[32], uint32_t* offset,
                              uint32_t* total_length) {
  return workflow &&
         (workflow->phase == ERC7730_WORKFLOW_REPLAY ||
          workflow->phase == ERC7730_WORKFLOW_SELECT) &&
         erc7730_catalog_preloaded_replay_waiting(definition_id, offset,
                                                  total_length);
}

static bool begin_selection_replay(Erc7730Workflow* workflow,
                                   uint8_t selection_kind) {
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_READY ||
      selection_kind == ERC7730_SELECTION_NONE)
    return false;
  uint8_t definition_id[32];
  uint32_t total_length = 0;
  if (!erc7730_catalog_preloaded_replay_begin(definition_id, &total_length) ||
      memcmp(definition_id, workflow->identity.definition_id, 32) != 0 ||
      total_length != workflow->identity.envelope_length) {
    memzero(definition_id, sizeof(definition_id));
    fail(workflow);
    return false;
  }
  memzero(definition_id, sizeof(definition_id));
  workflow->selection_kind = selection_kind;
  workflow->phase = ERC7730_WORKFLOW_SELECT;
  return true;
}

/* Clears the selection and returns the length of program section `type`. */
static bool selection_section(Erc7730Workflow* workflow, uint8_t type,
                              uint32_t* length) {
  Erc7730ProgramSection section;
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_READY ||
      !erc7730_program_index_section(&workflow->loader.index, type, &section))
    return false;
  memzero(&workflow->selection, sizeof(workflow->selection));
  *length = section.length;
  return true;
}

bool erc7730_workflow_select_display(Erc7730Workflow* workflow,
                                     uint16_t instruction_index) {
  uint32_t length;
  if (!selection_section(workflow, 7, &length)) return false;
  erc7730_program_display_begin(&workflow->selection.display, length,
                                instruction_index);
  return !workflow->selection.display.failed &&
         begin_selection_replay(workflow, ERC7730_SELECTION_DISPLAY);
}

bool erc7730_workflow_select_string(Erc7730Workflow* workflow,
                                    uint16_t string_index) {
  uint32_t length;
  if (!selection_section(workflow, 1, &length)) return false;
  erc7730_program_string_begin(&workflow->selection.string, length,
                               string_index);
  return !workflow->selection.string.failed &&
         begin_selection_replay(workflow, ERC7730_SELECTION_STRING);
}

bool erc7730_workflow_select_formatter(Erc7730Workflow* workflow,
                                       uint16_t formatter_index) {
  uint32_t length;
  if (!selection_section(workflow, 6, &length)) return false;
  erc7730_program_formatter_begin(&workflow->selection.formatter, length,
                                  formatter_index);
  return !workflow->selection.formatter.failed &&
         begin_selection_replay(workflow, ERC7730_SELECTION_FORMATTER);
}

bool erc7730_workflow_select_path(Erc7730Workflow* workflow,
                                  uint16_t path_index) {
  uint32_t length;
  if (!selection_section(workflow, 3, &length)) return false;
  erc7730_program_path_begin(&workflow->selection.path, length, path_index);
  return !workflow->selection.path.failed &&
         begin_selection_replay(workflow, ERC7730_SELECTION_PATH);
}

bool erc7730_workflow_select_literal(Erc7730Workflow* workflow,
                                     uint16_t literal_index) {
  uint32_t length;
  if (!selection_section(workflow, 4, &length)) return false;
  erc7730_program_literal_begin(&workflow->selection.literal, length,
                                literal_index);
  return !workflow->selection.literal.failed &&
         begin_selection_replay(workflow, ERC7730_SELECTION_LITERAL);
}

static bool feed_selection_program(Erc7730Workflow* workflow,
                                   uint32_t program_offset,
                                   const uint8_t* program_data,
                                   size_t program_data_len) {
  if (program_data_len == 0) return true;
  uint8_t section_type = 0;
  switch (workflow->selection_kind) {
    case ERC7730_SELECTION_DISPLAY:
      section_type = 7;
      break;
    case ERC7730_SELECTION_STRING:
      section_type = 1;
      break;
    case ERC7730_SELECTION_FORMATTER:
      section_type = 6;
      break;
    case ERC7730_SELECTION_PATH:
      section_type = 3;
      break;
    case ERC7730_SELECTION_LITERAL:
      section_type = 4;
      break;
    default:
      return false;
  }
  Erc7730ProgramSection section;
  if (!erc7730_program_index_section(&workflow->loader.index, section_type,
                                     &section) ||
      program_data_len > UINT32_MAX - program_offset)
    return false;
  const uint32_t chunk_end = program_offset + (uint32_t)program_data_len;
  const uint32_t section_end = section.offset + section.length;
  const uint32_t overlap_start =
      program_offset > section.offset ? program_offset : section.offset;
  const uint32_t overlap_end =
      chunk_end < section_end ? chunk_end : section_end;
  if (overlap_start >= overlap_end) return true;
  const uint8_t* overlap_data = program_data + (overlap_start - program_offset);
  const size_t overlap_length = overlap_end - overlap_start;
  const uint32_t section_offset = overlap_start - section.offset;
  if (workflow->selection_kind == ERC7730_SELECTION_DISPLAY)
    return erc7730_program_display_feed(&workflow->selection.display,
                                        section_offset, overlap_data,
                                        overlap_length);
  if (workflow->selection_kind == ERC7730_SELECTION_STRING)
    return erc7730_program_string_feed(&workflow->selection.string,
                                       section_offset, overlap_data,
                                       overlap_length);
  if (workflow->selection_kind == ERC7730_SELECTION_FORMATTER)
    return erc7730_program_formatter_feed(&workflow->selection.formatter,
                                          section_offset, overlap_data,
                                          overlap_length);
  if (workflow->selection_kind == ERC7730_SELECTION_PATH)
    return erc7730_program_path_feed(&workflow->selection.path, section_offset,
                                     overlap_data, overlap_length);
  if (workflow->selection_kind == ERC7730_SELECTION_LITERAL)
    return erc7730_program_literal_feed(&workflow->selection.literal,
                                        section_offset, overlap_data,
                                        overlap_length);
  return false;
}

Erc7730CatalogResult erc7730_workflow_selection_feed(
    Erc7730Workflow* workflow, const EthereumClearSignDefinitionChunk* chunk,
    bool* complete) {
  if (complete) *complete = false;
  if (!workflow || !chunk || !complete ||
      workflow->phase != ERC7730_WORKFLOW_SELECT ||
      chunk->definition_id.size != 32 || chunk->data.size == 0 ||
      chunk->data.size > ERC7730_TRANSPORT_CHUNK_MAX) {
    fail(workflow);
    return ERC7730_CATALOG_BAD_SEQUENCE;
  }
  uint32_t next_offset = 0, program_offset = 0;
  const uint8_t* program_data = NULL;
  size_t program_data_len = 0;
  const Erc7730CatalogResult result = erc7730_catalog_preloaded_replay_feed(
      chunk->definition_id.bytes, chunk->offset, chunk->total_length,
      chunk->data.bytes, chunk->data.size, &next_offset, complete,
      &program_offset, &program_data, &program_data_len);
  (void)next_offset;
  if ((result != ERC7730_CATALOG_MORE && result != ERC7730_CATALOG_COMPLETE) ||
      !feed_selection_program(workflow, program_offset, program_data,
                              program_data_len)) {
    fail(workflow);
    return result == ERC7730_CATALOG_MORE || result == ERC7730_CATALOG_COMPLETE
               ? ERC7730_CATALOG_BAD_PROGRAM
               : result;
  }
  if (result == ERC7730_CATALOG_COMPLETE) {
    Erc7730CatalogIdentity replayed;
    bool selection_complete = false;
    switch (workflow->selection_kind) {
      case ERC7730_SELECTION_DISPLAY:
        selection_complete = workflow->selection.display.complete &&
                             !workflow->selection.display.failed;
        break;
      case ERC7730_SELECTION_STRING:
        selection_complete = workflow->selection.string.complete &&
                             !workflow->selection.string.failed;
        break;
      case ERC7730_SELECTION_FORMATTER:
        selection_complete = workflow->selection.formatter.complete &&
                             !workflow->selection.formatter.failed;
        break;
      case ERC7730_SELECTION_PATH:
        selection_complete = workflow->selection.path.complete &&
                             !workflow->selection.path.failed;
        break;
      case ERC7730_SELECTION_LITERAL:
        selection_complete = workflow->selection.literal.complete &&
                             !workflow->selection.literal.failed;
        break;
      default:
        break;
    }
    if (!*complete || !selection_complete ||
        !erc7730_catalog_preloaded(&replayed) ||
        memcmp(&replayed, &workflow->identity, sizeof(replayed)) != 0) {
      memzero(&replayed, sizeof(replayed));
      fail(workflow);
      return ERC7730_CATALOG_BAD_PROGRAM;
    }
    memzero(&replayed, sizeof(replayed));
    workflow->phase = ERC7730_WORKFLOW_READY;
  }
  return result;
}

static bool selected(const Erc7730Workflow* workflow, uint8_t kind) {
  return workflow && workflow->phase != ERC7730_WORKFLOW_IDLE &&
         workflow->phase != ERC7730_WORKFLOW_FAILED &&
         workflow->selection_kind == kind;
}

bool erc7730_workflow_selected_display(const Erc7730Workflow* workflow,
                                       Erc7730DisplayInstruction* instruction,
                                       uint16_t* instruction_count) {
  return selected(workflow, ERC7730_SELECTION_DISPLAY) &&
         erc7730_program_display_complete(&workflow->selection.display,
                                          instruction, instruction_count);
}

bool erc7730_workflow_selected_string(const Erc7730Workflow* workflow,
                                      const char** value, size_t* value_len) {
  return selected(workflow, ERC7730_SELECTION_STRING) &&
         erc7730_program_string_complete(&workflow->selection.string, value,
                                         value_len);
}

bool erc7730_workflow_selected_formatter(const Erc7730Workflow* workflow,
                                         Erc7730Formatter* formatter) {
  return selected(workflow, ERC7730_SELECTION_FORMATTER) &&
         erc7730_program_formatter_complete(&workflow->selection.formatter,
                                            formatter);
}

bool erc7730_workflow_selected_path(const Erc7730Workflow* workflow,
                                    Erc7730Path* path) {
  return selected(workflow, ERC7730_SELECTION_PATH) &&
         erc7730_program_path_complete(&workflow->selection.path, path);
}

Erc7730CatalogResult erc7730_workflow_replay_feed(
    Erc7730Workflow* workflow, const EthereumClearSignDefinitionChunk* chunk,
    bool* complete) {
  if (complete) *complete = false;
  if (!workflow || !chunk || !complete ||
      workflow->phase != ERC7730_WORKFLOW_REPLAY ||
      chunk->definition_id.size != 32 || chunk->data.size == 0 ||
      chunk->data.size > ERC7730_TRANSPORT_CHUNK_MAX) {
    fail(workflow);
    return ERC7730_CATALOG_BAD_SEQUENCE;
  }
  uint32_t next_offset = 0;
  uint32_t program_offset = 0;
  const uint8_t* program_data = NULL;
  size_t program_data_len = 0;
  const Erc7730CatalogResult result = erc7730_catalog_preloaded_replay_feed(
      chunk->definition_id.bytes, chunk->offset, chunk->total_length,
      chunk->data.bytes, chunk->data.size, &next_offset, complete,
      &program_offset, &program_data, &program_data_len);
  (void)next_offset;
  if ((result != ERC7730_CATALOG_MORE && result != ERC7730_CATALOG_COMPLETE) ||
      (program_data_len != 0 &&
       !erc7730_program_loader_feed(&workflow->loader, program_offset,
                                    program_data, program_data_len))) {
    fail(workflow);
    return result == ERC7730_CATALOG_MORE || result == ERC7730_CATALOG_COMPLETE
               ? ERC7730_CATALOG_BAD_PROGRAM
               : result;
  }
  if (result == ERC7730_CATALOG_COMPLETE) {
    Erc7730AbiProgram program;
    Erc7730CatalogIdentity replayed;
    if (!*complete ||
        !erc7730_program_loader_complete(&workflow->loader, &program) ||
        !erc7730_catalog_preloaded(&replayed) ||
        memcmp(&replayed, &workflow->identity, sizeof(replayed)) != 0) {
      memzero(&replayed, sizeof(replayed));
      fail(workflow);
      return ERC7730_CATALOG_BAD_PROGRAM;
    }
    memzero(&replayed, sizeof(replayed));
    workflow->phase = ERC7730_WORKFLOW_READY;
  }
  return result;
}

bool erc7730_workflow_restore_and_start_calldata(Erc7730Workflow* workflow,
                                                 EthereumSignTx* tx) {
  if (!workflow || !tx || workflow->phase != ERC7730_WORKFLOW_READY ||
      !erc7730_tx_continuation_restore(&workflow->continuation, tx)) {
    fail(workflow);
    return false;
  }
  Erc7730AbiProgram program;
  /* At depth 1 the stream decodes only the inner call's arguments, located
   * inside the outer arguments that are replayed and hashed in full. */
  const uint32_t outer = tx->data_length >= 4 ? tx->data_length - 4u : 0;
  const bool inner = workflow->depth != 0;
  /* Only the outer call may carry bytes after its arguments, and only when
   * its definition says so. */
  if (tx->data_length < 4 ||
      (inner && (workflow->inner_length < 4 || workflow->inner_offset > outer ||
                 workflow->inner_length > outer - workflow->inner_offset)) ||
      !erc7730_program_loader_complete(&workflow->loader, &program) ||
      (inner ? erc7730_abi_stream_begin(&workflow->calldata, &program,
                                        workflow->inner_length - 4u)
       : workflow->identity.trailing_data
           ? erc7730_abi_stream_begin_suffixed(&workflow->calldata, &program,
                                               outer)
           : erc7730_abi_stream_begin(&workflow->calldata, &program, outer)) !=
          ERC7730_ABI_OK) {
    fail(workflow);
    return false;
  }
  workflow->outer_total = outer;
  workflow->outer_received = 0;
  workflow->phase = ERC7730_WORKFLOW_CALLDATA;
  sha256_Init(&workflow->calldata_hash);
  sha256_Update(&workflow->calldata_hash, tx->data_initial_chunk.bytes,
                tx->data_initial_chunk.size);
  return true;
}

/* A calldata definition inside SafeTx.data uses the existing ABI interpreter,
 * but all its input still comes from a full, digest-checked EIP-712 rewalk.
 * Offsets are relative to the beginning of the signed bytes leaf. */
bool erc7730_workflow_start_typed_inner(Erc7730Workflow* workflow,
                                        const Erc7730Path* path, bool length) {
  if (!workflow || !workflow->typed_root || workflow->typed_data ||
      workflow->depth == 0 || workflow->phase != ERC7730_WORKFLOW_READY ||
      workflow->inner_length < 4 ||
      workflow->inner_offset > workflow->typed_length ||
      workflow->inner_length > workflow->typed_length - workflow->inner_offset)
    return false;
  Erc7730AbiProgram program;
  if (!erc7730_program_loader_complete(&workflow->loader, &program) ||
      erc7730_abi_stream_begin(&workflow->calldata, &program,
                               workflow->inner_length - 4u) != ERC7730_ABI_OK)
    return false;
  if (path) {
    if (path->source != 1 || !erc7730_cap_path(path) ||
        (length && (path->step_count < 2 || workflow->iterating ||
                    path->steps[path->step_count - 1u].opcode != 2)))
      return false;
    int32_t components[ERC7730_ABI_MAX_DEPTH];
    const uint8_t count = path->step_count - (length ? 1u : 0u);
    for (uint8_t i = 0; i < count; i++) {
      if (path->steps[i].opcode == 1)
        components[i] = path->steps[i].first;
      else if (path->steps[i].opcode == 2 && workflow->iterating)
        components[i] = workflow->iteration_index;
      else
        return false;
    }
    if (erc7730_abi_stream_capture_path(&workflow->calldata, components,
                                        count) != ERC7730_ABI_OK)
      return false;
    workflow->calldata.capture_locate =
        workflow->field.kind == 13 && workflow->field.pending_role == 1;
  }
  workflow->outer_total = workflow->typed_length;
  workflow->outer_received = 0;
  workflow->phase = ERC7730_WORKFLOW_CALLDATA;
  sha256_Init(&workflow->calldata_hash);
  return true;
}

bool erc7730_workflow_restore_and_start_capture(Erc7730Workflow* workflow,
                                                EthereumSignTx* tx,
                                                const Erc7730Path* path) {
  if (!workflow || !tx || !path || path->source != 1 || !erc7730_cap_path(path))
    return false;
  int32_t components[ERC7730_ABI_MAX_DEPTH];
  for (uint8_t i = 0; i < path->step_count; i++) {
    if (path->steps[i].opcode == 2 && workflow->iterating) {
      /* "every element": the iteration's current element */
      components[i] = workflow->iteration_index;
    } else if (path->steps[i].opcode == 1) {
      components[i] = path->steps[i].first;
    } else {
      return false;
    }
  }
  if (!erc7730_workflow_restore_and_start_calldata(workflow, tx)) {
    memzero(components, sizeof(components));
    return false;
  }
  const Erc7730AbiResult result = erc7730_abi_stream_capture_path(
      &workflow->calldata, components, path->step_count);
  /* Embedded calldata is located, not captured: it may be any length. */
  workflow->calldata.capture_locate =
      workflow->field.kind == 13 && workflow->field.pending_role == 1;
  memzero(components, sizeof(components));
  if (result != ERC7730_ABI_OK) {
    fail(workflow);
    return false;
  }
  return true;
}

bool erc7730_workflow_restore_and_start_length(Erc7730Workflow* workflow,
                                               EthereumSignTx* tx,
                                               const Erc7730Path* path) {
  if (!workflow || !tx || !path || workflow->iterating || path->source != 1 ||
      path->step_count < 2 || !erc7730_cap_path(path) ||
      path->steps[path->step_count - 1u].opcode != 2)
    return false;
  Erc7730Path array = *path;
  array.step_count--;
  for (uint8_t i = 0; i < array.step_count; i++)
    if (array.steps[i].opcode != 1) return false;
  return erc7730_workflow_restore_and_start_capture(workflow, tx, &array);
}

/* Typed data: the leaf `path` names or, for `length`, the element count of
 * the array an iteration path walks (the path without its final "every
 * element" step), which the stream sends at the array's own path before its
 * elements. Inside an iteration an "every element" step is the iteration's
 * current element. */
static bool start_eip712_capture(Erc7730Workflow* workflow,
                                 const Erc7730Path* path, bool length) {
  if (!workflow || !path || !workflow->typed_data ||
      workflow->phase != ERC7730_WORKFLOW_READY || path->source != 1 ||
      !erc7730_cap_path(path))
    return false;
  uint8_t steps = path->step_count;
  if (length &&
      (workflow->iterating || steps < 2 || path->steps[--steps].opcode != 2))
    return false;
  Erc7730AbiProgram program;
  if (!erc7730_program_loader_complete(&workflow->loader, &program))
    return false;
  if (workflow->field.kind == 13) {
    /* Initially support only Safe's canonical transaction schema and its
     * actual data member. In particular an arbitrary typed bytes field must
     * never bypass Safe's operation/delegatecall policy. */
    static const uint8_t safe_type_hash[32] = {
        0xbb, 0x83, 0x10, 0xd4, 0x86, 0x36, 0x8d, 0xb6, 0xbd, 0x6f, 0x84,
        0x94, 0x02, 0xfd, 0xd7, 0x3a, 0xd5, 0x3d, 0x31, 0x6b, 0x5a, 0x4b,
        0x26, 0x44, 0xad, 0x6e, 0xfe, 0x0f, 0x94, 0x12, 0x86, 0xd8};
    if (workflow->field.pending_role == 1 &&
        (memcmp(workflow->identity.selector_or_type_hash, safe_type_hash, 32) !=
             0 ||
         path->step_count != 1 || path->steps[0].opcode != 1 ||
         path->steps[0].first != 2))
      return false;
  }
  uint16_t node = program.root;
  memzero(&workflow->calldata, sizeof(workflow->calldata));
  for (uint8_t i = 0; i < steps; i++) {
    const bool every = path->steps[i].opcode == 2 && workflow->iterating;
    if ((path->steps[i].opcode != 1 && !every) || node >= program.node_count)
      return false;
    const Erc7730AbiNode* parent = &program.nodes[node];
    const int32_t requested =
        every ? (int32_t)workflow->iteration_index : path->steps[i].first;
    if (parent->kind == ERC7730_ABI_TUPLE && !every) {
      if (requested < 0 || (uint32_t)requested >= parent->child_count)
        return false;
      node = (uint16_t)(parent->first_child + (uint32_t)requested);
    } else if (parent->kind == ERC7730_ABI_ARRAY) {
      if (parent->child_count != 1 ||
          (parent->array_length != ERC7730_ABI_DYNAMIC_ARRAY &&
           ((requested >= 0 && (uint32_t)requested >= parent->array_length) ||
            (requested < 0 &&
             (uint32_t)(-(int64_t)requested) > parent->array_length))))
        return false;
      node = parent->first_child;
    } else {
      return false;
    }
    workflow->calldata.capture_path[i] = requested;
  }
  if (node >= program.node_count ||
      (length ? program.nodes[node].kind != ERC7730_ABI_ARRAY
              : program.nodes[node].kind > ERC7730_ABI_STRING))
    return false;
  workflow->calldata.capture_path_count = steps;
  workflow->calldata.capture.node = node;
  workflow->calldata.capture_enabled = true;
  workflow->calldata.capture_locate =
      workflow->field.kind == 13 && workflow->field.pending_role == 1;
  workflow->phase = ERC7730_WORKFLOW_TYPED_DATA;
  return true;
}

bool erc7730_workflow_start_eip712_capture(Erc7730Workflow* workflow,
                                           const Erc7730Path* path) {
  return start_eip712_capture(workflow, path, false);
}

bool erc7730_workflow_start_eip712_length(Erc7730Workflow* workflow,
                                          const Erc7730Path* path) {
  return start_eip712_capture(workflow, path, true);
}

static bool normalize_eip712_capture(const Erc7730AbiNode* node,
                                     const uint8_t* value, size_t value_len,
                                     Erc7730AbiCapture* capture) {
  if (!node || (!value && value_len != 0) || !capture) return false;
  capture->length = 32;
  if (node->kind == ERC7730_ABI_UINT || node->kind == ERC7730_ABI_INT) {
    const size_t width = node->size / 8u;
    if (width == 0 || width > 32 || value_len != width) return false;
    memset(capture->data,
           node->kind == ERC7730_ABI_INT && (value[0] & 0x80u) ? 0xff : 0,
           32 - width);
    memcpy(capture->data + 32 - width, value, width);
    return true;
  }
  if (node->kind == ERC7730_ABI_ADDRESS) {
    if (value_len != 20) return false;
    memzero(capture->data, 12);
    memcpy(capture->data + 12, value, 20);
    return true;
  }
  if (node->kind == ERC7730_ABI_BOOL) {
    if (value_len != 1 || value[0] > 1) return false;
    memzero(capture->data, 31);
    capture->data[31] = value[0];
    return true;
  }
  if (node->kind == ERC7730_ABI_FIXED_BYTES) {
    if (node->size == 0 || node->size > 32 || value_len != node->size)
      return false;
    memcpy(capture->data, value, value_len);
    memzero(capture->data + value_len, 32 - value_len);
    return true;
  }
  if (node->kind == ERC7730_ABI_ARRAY) {
    /* An iteration's count: the big-endian uint16 streamed at the array. */
    if (value_len != 2) return false;
    memzero(capture->data, 30);
    memcpy(capture->data + 30, value, 2);
    return true;
  }
  if (node->kind == ERC7730_ABI_BYTES || node->kind == ERC7730_ABI_STRING) {
    if (value_len > sizeof(capture->data)) return false;
    memcpy(capture->data, value, value_len);
    capture->length = value_len;
    return true;
  }
  return false;
}

bool erc7730_workflow_eip712_observe(Erc7730Workflow* workflow,
                                     const uint32_t* member_path,
                                     size_t member_path_count,
                                     const uint8_t* value, size_t value_len,
                                     size_t whole_len, bool continuation) {
  if (workflow && workflow->typed_root && !workflow->typed_data &&
      workflow->phase == ERC7730_WORKFLOW_CALLDATA) {
    if (!member_path || !value || member_path_count < 2 || member_path[0] != 1)
      return false;
    if (member_path_count != 2 || member_path[1] != 2) return true;
    if ((!continuation && (workflow->outer_received != 0 ||
                           whole_len != workflow->typed_length)) ||
        (continuation && workflow->outer_received == 0))
      return false;
    return value_len == 0 ? workflow->typed_length == 0
                          : erc7730_workflow_calldata_feed(
                                workflow, value, value_len) == ERC7730_ABI_OK;
  }
  if (!workflow || !member_path || !value || whole_len < value_len ||
      workflow->phase != ERC7730_WORKFLOW_TYPED_DATA ||
      !workflow->calldata.capture_enabled || member_path_count < 2 ||
      member_path[0] != 1)
    return false;
  if (workflow->calldata.capture_locate && member_path_count == 2 &&
      member_path[1] == 3) {
    if (value_len != 1 || continuation || value[0] > 1) return false;
    workflow->safe_delegatecall = value[0] != 0;
  }
  if (member_path_count == 2 && member_path[1] == 0 && value_len == 20)
    memcpy(workflow->safe_module_to, value, 20);
  if (member_path_count == 2 && member_path[1] == 1 && value_len == 32)
    memcpy(workflow->safe_module_call, value, 32);
  /* Array lengths are streamed at the array's own path before its elements.
   * Resolve a signed negative component from that device-validated length,
   * then compare subsequent element paths using the resulting absolute index.
   */
  for (size_t i = 0; i < workflow->calldata.capture_path_count; i++) {
    const int32_t wanted = workflow->calldata.capture_path[i];
    if (wanted >= 0 || member_path_count != i + 1u) continue;
    bool prefix_matches = true;
    for (size_t j = 0; j < i; j++)
      prefix_matches &=
          member_path[j + 1u] == (uint32_t)workflow->calldata.capture_path[j];
    if (!prefix_matches) continue;
    if (value_len != 2) return false;
    const uint16_t length = (uint16_t)((value[0] << 8) | value[1]);
    const int64_t resolved = (int64_t)length + wanted;
    if (resolved < 0 || resolved >= length) return false;
    workflow->calldata.capture_path[i] = (int32_t)resolved;
    return true;
  }
  if (member_path_count != workflow->calldata.capture_path_count + 1u)
    return true;
  for (size_t i = 0; i < workflow->calldata.capture_path_count; i++)
    if (member_path[i + 1u] != (uint32_t)workflow->calldata.capture_path[i])
      return true;
  /* A long value is observed once, at its first chunk. The later chunks only
   * have to continue a value that was too long to capture. */
  if (workflow->calldata.capture_locate) {
    if ((!continuation && workflow->calldata.capture_found) ||
        (continuation && !workflow->calldata.capture_found))
      return false;
    if (!continuation) {
      if (whole_len > UINT32_MAX) return false;
      workflow->calldata.located_length = whole_len;
      workflow->typed_length = (uint32_t)whole_len;
      safe_batch_begin(&workflow->safe_batch,
                       member_path_count == 2 && member_path[1] == 2
                           ? workflow->typed_length
                           : 0,
                       workflow->batch_index);
    }
    const size_t received = workflow->calldata.received;
    if (value_len > workflow->typed_length - received) return false;
    const size_t keep = received >= ERC7730_ABI_LOCATE_PREFIX
                            ? 0
                            : (value_len < ERC7730_ABI_LOCATE_PREFIX - received
                                   ? value_len
                                   : ERC7730_ABI_LOCATE_PREFIX - received);
    if (keep) memcpy(workflow->calldata.capture.data + received, value, keep);
    workflow->calldata.capture.length += keep;
    workflow->calldata.received += value_len;
    workflow->calldata.capture_found = true;
    safe_batch_feed(&workflow->safe_batch, value, value_len);
    return true;
  }
  if (continuation)
    return workflow->calldata.capture_found &&
           workflow->calldata.capture_overflow;
  if (workflow->calldata.capture_found) return false;
  Erc7730AbiProgram program;
  if (!erc7730_program_loader_complete(&workflow->loader, &program) ||
      workflow->calldata.capture.node >= program.node_count)
    return false;
  const Erc7730AbiNode* leaf = &program.nodes[workflow->calldata.capture.node];
  if ((leaf->kind == ERC7730_ABI_BYTES || leaf->kind == ERC7730_ABI_STRING) &&
      whole_len > sizeof(workflow->calldata.capture.data)) {
    /* Too long to capture: keep only its length, as a calldata pass does. */
    workflow->calldata.capture_overflow = true;
    workflow->calldata.located_length = whole_len;
    workflow->calldata.capture.length = 0;
  } else if (whole_len != value_len ||
             !normalize_eip712_capture(leaf, value, value_len,
                                       &workflow->calldata.capture)) {
    return false;
  }
  workflow->calldata.capture_found = true;
  return true;
}

bool erc7730_workflow_eip712_finish(Erc7730Workflow* workflow) {
  if (workflow && workflow->typed_root && !workflow->typed_data)
    return erc7730_workflow_calldata_finish(workflow) == ERC7730_ABI_OK;
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_TYPED_DATA ||
      !workflow->calldata.capture_enabled || !workflow->calldata.capture_found)
    return false;
  if (workflow->calldata.capture_locate &&
      workflow->calldata.received != workflow->typed_length)
    return false;
  workflow->calldata.complete = true;
  workflow->phase = ERC7730_WORKFLOW_COMPLETE;
  return true;
}

bool erc7730_workflow_eip712_commit(Erc7730Workflow* workflow,
                                    const uint8_t domain[32],
                                    const uint8_t message[32]) {
  if (!workflow || !domain || !message ||
      !(workflow->typed_data || workflow->typed_root) ||
      workflow->phase != ERC7730_WORKFLOW_COMPLETE)
    return false;
  uint8_t digest[32];
  sha256_Init(&workflow->calldata_hash);
  sha256_Update(&workflow->calldata_hash, domain, 32);
  sha256_Update(&workflow->calldata_hash, message, 32);
  sha256_Final(&workflow->calldata_hash, digest);
  const bool matches = !workflow->reviewed_digest_set ||
                       memcmp(workflow->reviewed_digest, digest, 32) == 0;
  if (matches) {
    memcpy(workflow->reviewed_digest, digest, 32);
    workflow->reviewed_digest_set = true;
  } else {
    fail(workflow);
  }
  memzero(digest, sizeof(digest));
  return matches;
}

bool erc7730_workflow_restore_complete(const Erc7730Workflow* workflow,
                                       EthereumSignTx* tx) {
  return workflow && tx && workflow->phase == ERC7730_WORKFLOW_COMPLETE &&
         erc7730_tx_continuation_restore(&workflow->continuation, tx);
}

bool erc7730_workflow_start_signing(Erc7730Workflow* workflow,
                                    EthereumSignTx* tx) {
  /* READY: the display program ended after a field that captured nothing. */
  if (!workflow || workflow->typed_data ||
      (workflow->phase != ERC7730_WORKFLOW_COMPLETE &&
       workflow->phase != ERC7730_WORKFLOW_READY) ||
      !workflow->reviewed_digest_set) {
    fail(workflow);
    return false;
  }
  workflow->phase = ERC7730_WORKFLOW_READY;
  if (!erc7730_workflow_restore_and_start_calldata(workflow, tx)) return false;
  workflow->signing_pass = true;
  return true;
}

/* Safe's execTransaction, execTransactionFromModule and
 * execTransactionFromModuleReturnData, and Zodiac Roles v1/v2
 * execTransactionWithRole and execTransactionWithRoleReturnData, take
 * (to, value, data, operation, ...): operation 1 delegatecalls `to`, running
 * its code as the Safe. */
bool erc7730_safe_exec_selector(const uint8_t selector[4]) {
  return safe_exec_words(selector) != 0;
}

/* Safe's setup(owners, threshold, to, data, ...) delegatecalls a nonzero `to`
 * (argument bytes 64..95) with `data`, and moves no value doing it. */
static bool safe_setup_selector(const uint8_t selector[4]) {
  static const uint8_t setup[4] = {0xb6, 0x3e, 0x80, 0x0d};
  return memcmp(selector, setup, 4) == 0;
}

/* One more big-endian byte (`k` of 32) of a word read as a uint32_t:
 * UINT32_MAX once a byte above the low four is nonzero. */
static uint32_t word_u32(uint32_t value, uint32_t k, uint8_t byte) {
  if (value == UINT32_MAX) return value;
  if (k < 28) return byte ? UINT32_MAX : value;
  return value << 8 | byte;
}

/* Byte `at` of a setup()'s arguments: `to` is word 2 and the offset of `data`
 * word 3. `data` (length word, then bytes) is read only past the eight head
 * words, as Solidity lays it out, and only when `to` is a clean address word;
 * otherwise it is not read, and the module call stays unrecognised. */
static void safe_module_feed(Erc7730Workflow* workflow, uint32_t at,
                             uint8_t byte) {
  if (at == 0) {
    memzero(workflow->safe_module_to, sizeof(workflow->safe_module_to));
    memzero(workflow->safe_module_call, sizeof(workflow->safe_module_call));
    workflow->safe_module_at = 0;
    workflow->safe_module_length = 0;
  }
  if (at >= 64 && at < 76) {
    if (byte) workflow->safe_module_at = UINT32_MAX;
  } else if (at >= 76 && at < 96) {
    workflow->safe_module_to[at - 76] = byte;
  } else if (at >= 96 && at < 128) {
    workflow->safe_module_at =
        word_u32(workflow->safe_module_at, at - 96, byte);
  } else if (at >= 128 && workflow->safe_module_at >= 256 &&
             workflow->safe_module_at != UINT32_MAX &&
             at >= workflow->safe_module_at) {
    const uint32_t k = at - workflow->safe_module_at;
    if (k < 32)
      workflow->safe_module_length =
          word_u32(workflow->safe_module_length, k, byte);
    else if (k - 32u < sizeof(workflow->safe_module_call))
      workflow->safe_module_call[k - 32u] = byte;
  }
}

/* Byte `at` of an exec's arguments: `to` is word 0, the offset of `data` word
 * 2. Kept in the setup() module slots, which an exec level does not use. */
static void safe_exec_feed(Erc7730Workflow* workflow, uint32_t at,
                           uint8_t byte) {
  if (at == 0) {
    memzero(workflow->safe_module_to, sizeof(workflow->safe_module_to));
    workflow->safe_module_at = 0;
  }
  if (at >= 32 && at < 64) workflow->safe_module_call[at - 32] = byte;
  if (at < 12) {
    if (byte) workflow->safe_module_at = UINT32_MAX;
  } else if (at < 32) {
    workflow->safe_module_to[at - 12] = byte;
  } else if (at >= 64 && at < 96) {
    workflow->safe_module_at =
        word_u32(workflow->safe_module_at, at - 64, byte);
  }
}

bool erc7730_workflow_safe_setup_to_l2(const Erc7730Workflow* workflow,
                                       const Erc7730Field* field) {
  if (!workflow || workflow->typed_data ||
      !safe_setup_selector(workflow->identity.selector_or_type_hash) ||
      workflow->safe_module_length != sizeof(workflow->safe_module_call) ||
      !eip712_safe_setup_to_l2(workflow->identity.chain_id,
                               workflow->safe_module_to,
                               workflow->safe_module_call))
    return false;
  if (!field) return true;
  /* The field's located call is that `data`, called on that `to`. */
  const uint32_t args = workflow->depth == 0 ? 0u : workflow->inner_offset + 4u;
  return field->kind == 13 && field->has_inner && field->has_address &&
         field->inner_length == sizeof(workflow->safe_module_call) &&
         field->inner_offset == args + workflow->safe_module_at + 32u &&
         memcmp(field->address, workflow->safe_module_to, 20) == 0;
}

static bool batch_free(const Erc7730Workflow* workflow) {
  return !workflow->batch_active || workflow->batch_depth == workflow->depth;
}

/* Feed the batch walker this chunk's part of the located delegatecall data. */
static void safe_batch_observe(Erc7730Workflow* workflow, const uint8_t* data,
                               size_t data_len) {
  const Erc7730AbiStream* abi = &workflow->calldata;
  if (workflow->typed_root || !workflow->safe_delegatecall ||
      !abi->capture_locate || !abi->located_offset || !batch_free(workflow))
    return;
  const uint32_t start =
      (workflow->depth == 0 ? 0u : workflow->inner_offset + 4u) +
      (uint32_t)abi->located_offset;
  const uint32_t end = start + (uint32_t)abi->located_length;
  const uint32_t from = workflow->outer_received;
  const uint32_t to = from + (uint32_t)data_len;
  const uint32_t lo = from > start ? from : start;
  const uint32_t hi = to < end ? to : end;
  if (lo >= hi) return;
  if (lo == start)
    safe_batch_begin(&workflow->safe_batch, (uint32_t)abi->located_length,
                     workflow->batch_active ? workflow->batch_index : 0);
  safe_batch_feed(&workflow->safe_batch, data + (lo - from), hi - lo);
}

Erc7730AbiResult erc7730_workflow_calldata_feed(Erc7730Workflow* workflow,
                                                const uint8_t* data,
                                                size_t data_len) {
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_CALLDATA || !data ||
      data_len == 0) {
    fail(workflow);
    return ERC7730_ABI_BOUNDS;
  }
  if (data_len > workflow->outer_total - workflow->outer_received) {
    fail(workflow);
    return ERC7730_ABI_BOUNDS;
  }
  /* The first pass reads an approval's words for the allowance policy. */
  if (workflow->depth == 0 && !workflow->calldata_validated &&
      (workflow->allowance & ERC7730_ALLOWANCE_CALL)) {
    for (size_t i = 0; i < data_len && workflow->outer_received + i < 64; i++) {
      const uint32_t at = workflow->outer_received + (uint32_t)i;
      if (at < 12 && data[i] != 0)
        workflow->allowance |= ERC7730_ALLOWANCE_DIRTY;
      if (at >= 12 && at < 32) workflow->allowance_spender[at - 12] = data[i];
      if (at >= 32) workflow->field.approval_amount[at - 32] = data[i];
    }
  }
  Erc7730AbiResult result = ERC7730_ABI_OK;
  if (workflow->depth == 0) {
    result = erc7730_abi_stream_feed(
        &workflow->calldata, workflow->calldata.received, data, data_len);
  } else {
    /* Feed only the inner call's arguments (after its selector). */
    const uint32_t start = workflow->inner_offset + 4u;
    const uint32_t end = workflow->inner_offset + workflow->inner_length;
    const uint32_t from = workflow->outer_received;
    const uint32_t to = from + (uint32_t)data_len;
    const uint32_t lo = from > start ? from : start;
    const uint32_t hi = to < end ? to : end;
    if (lo < hi)
      result = erc7730_abi_stream_feed(&workflow->calldata, lo - start,
                                       data + (lo - from), hi - lo);
  }
  if (result != ERC7730_ABI_OK) {
    fail(workflow);
  } else {
    /* The operation word (argument bytes 96..127 of this level's call) is
     * read from the signed calldata, whatever the definition shows: anything
     * but 0 is not a plain call. For setup() the word is `to` (64..95):
     * anything but 0 is delegatecalled. */
    const uint8_t* selector = workflow->identity.selector_or_type_hash;
    const bool setup = safe_setup_selector(selector);
    if (setup || erc7730_safe_exec_selector(selector)) {
      static const uint8_t exec_tx[4] = {0x6a, 0x76, 0x12, 0x02};
      /* This level's own arguments: the whole call at the top level, else the
       * located payload after its selector. */
      const uint32_t args =
          workflow->depth == 0 ? 0u : workflow->inner_offset + 4u;
      const uint32_t base = args + (setup ? 64u : 96u);
      const uint32_t end = workflow->depth == 0 ? workflow->outer_total
                                                : workflow->inner_offset +
                                                      workflow->inner_length;
      const bool pays = setup || memcmp(selector, exec_tx, 4) == 0;
      for (size_t i = 0; i < data_len; i++) {
        const uint32_t at = workflow->outer_received + (uint32_t)i;
        if (at >= base && at < base + 32u && data[i] != 0)
          workflow->safe_delegatecall = true;
        if (at < args || at >= end) continue;
        if (data[i] && at - args >= 192 && at - args < 224 && pays)
          workflow->safe_pays = true;
        if (setup)
          safe_module_feed(workflow, at - args, data[i]);
        else
          safe_exec_feed(workflow, at - args, data[i]);
      }
    }
    safe_batch_observe(workflow, data, data_len);
    sha256_Update(&workflow->calldata_hash, data, data_len);
    /* Under a typed root the union holds the settlement, not the tail. */
    for (size_t i = 0; i < data_len && !workflow->typed_root; i++)
      workflow->suffix_tail[(workflow->outer_received + i) &
                            (ERC7730_SUFFIX_SHOWN_MAX - 1u)] = data[i];
    workflow->outer_received += (uint32_t)data_len;
  }
  return result;
}

Erc7730AbiResult erc7730_workflow_calldata_finish(Erc7730Workflow* workflow) {
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_CALLDATA) {
    fail(workflow);
    return ERC7730_ABI_BOUNDS;
  }
  const Erc7730AbiResult result =
      workflow->outer_received != workflow->outer_total
          ? ERC7730_ABI_BOUNDS
          : erc7730_abi_stream_finish(&workflow->calldata);
  if (result != ERC7730_ABI_OK) {
    fail(workflow);
    return result;
  }
  if (workflow->depth == 0)
    workflow->suffix_length =
        (uint32_t)erc7730_abi_stream_suffix(&workflow->calldata);
  if (workflow->suffix_length > ERC7730_SUFFIX_SHOWN_MAX) {
    fail(workflow);
    return ERC7730_ABI_BOUNDS;
  }
  /* The full EIP-712 digest is checked immediately after this ABI pass,
   * before its intent, fields or any signature can be approved. */
  if (workflow->typed_root) {
    workflow->phase = ERC7730_WORKFLOW_COMPLETE;
    return ERC7730_ABI_OK;
  }
  uint8_t digest[32];
  sha256_Final(&workflow->calldata_hash, digest);
  const bool matches = !workflow->reviewed_digest_set ||
                       memcmp(workflow->reviewed_digest, digest, 32) == 0;
  if (matches && !workflow->reviewed_digest_set) {
    memcpy(workflow->reviewed_digest, digest, 32);
    workflow->reviewed_digest_set = true;
  }
  memzero(digest, sizeof(digest));
  if (!matches) {
    fail(workflow);
    return ERC7730_ABI_NON_CANONICAL;
  }
  workflow->phase = ERC7730_WORKFLOW_COMPLETE;
  return ERC7730_ABI_OK;
}

bool erc7730_workflow_active(const Erc7730Workflow* workflow) {
  return workflow && (workflow->phase == ERC7730_WORKFLOW_REPLAY ||
                      workflow->phase == ERC7730_WORKFLOW_SELECT ||
                      workflow->phase == ERC7730_WORKFLOW_READY ||
                      workflow->phase == ERC7730_WORKFLOW_CALLDATA ||
                      workflow->phase == ERC7730_WORKFLOW_TYPED_DATA ||
                      workflow->phase == ERC7730_WORKFLOW_FETCH);
}

bool erc7730_workflow_complete(const Erc7730Workflow* workflow) {
  return workflow && workflow->phase == ERC7730_WORKFLOW_COMPLETE;
}

bool erc7730_workflow_calldata_waiting(const Erc7730Workflow* workflow,
                                       size_t* remaining) {
  if (!workflow || !remaining || workflow->phase != ERC7730_WORKFLOW_CALLDATA ||
      workflow->outer_received > workflow->outer_total)
    return false;
  *remaining = workflow->outer_total - workflow->outer_received;
  return *remaining != 0;
}

const Erc7730CatalogIdentity* erc7730_workflow_identity(
    const Erc7730Workflow* workflow) {
  if (!erc7730_workflow_active(workflow) &&
      !erc7730_workflow_complete(workflow))
    return NULL;
  return &workflow->identity;
}

bool erc7730_workflow_allowance_checked(const Erc7730Workflow* workflow) {
  return workflow && workflow->signing_pass && !workflow->typed_data &&
         workflow->phase == ERC7730_WORKFLOW_CALLDATA &&
         (workflow->allowance & ERC7730_ALLOWANCE_CHECKED) != 0;
}

size_t erc7730_workflow_suffix(const Erc7730Workflow* workflow,
                               uint8_t out[ERC7730_SUFFIX_SHOWN_MAX]) {
  const uint32_t length = workflow && out ? workflow->suffix_length : 0;
  if (length == 0 || length > ERC7730_SUFFIX_SHOWN_MAX ||
      length > workflow->outer_total)
    return 0;
  const uint32_t start = workflow->outer_total - length;
  for (uint32_t i = 0; i < length; i++)
    out[i] =
        workflow->suffix_tail[(start + i) & (ERC7730_SUFFIX_SHOWN_MAX - 1u)];
  return length;
}

uint8_t erc7730_workflow_tier(const Erc7730Workflow* workflow) {
  if (!workflow) return METADATA_TIER_NONE;
  const uint8_t own = workflow->identity.tier;
  if (workflow->depth == 0) return own;
  const uint8_t above = workflow->frames[workflow->depth - 1u].tier;
  return own < above ? own : above;
}

bool erc7730_workflow_token_id_exempt(const Erc7730Workflow* workflow) {
  /* Only approve(address,uint256) is shared by ERC-20 and ERC-721.
   * increaseAllowance always grants an allowance. */
  return workflow && workflow->identity.second_word_token_id &&
         memcmp(workflow->identity.selector_or_type_hash, "\x09\x5e\xa7\xb3",
                4) == 0 &&
         erc7730_workflow_tier(workflow) == METADATA_TIER_KEEPKEY;
}

bool erc7730_workflow_vault(const Erc7730Workflow* workflow) {
  const uint8_t words = workflow->identity.vault_words;
  return words && (workflow->depth ? workflow->inner_length - 4
                                   : workflow->outer_total) == 32u * words;
}

bool erc7730_workflow_certified(const Erc7730Workflow* workflow) {
  return workflow && workflow->review_tier == METADATA_TIER_KEEPKEY &&
         (erc7730_workflow_active(workflow) ||
          erc7730_workflow_complete(workflow));
}

bool erc7730_workflow_preserve_selected_string(Erc7730Workflow* workflow,
                                               bool intent) {
  const char* value = NULL;
  size_t length = 0;
  if (!erc7730_workflow_selected_string(workflow, &value, &length) ||
      length == 0 || length > ERC7730_PROGRAM_MAX_STRING_LENGTH)
    return false;
  char* destination = intent ? workflow->intent : workflow->label;
  memcpy(destination, value, length);
  destination[length] = '\0';
  return true;
}

bool erc7730_workflow_format_captured_raw(const Erc7730Workflow* workflow,
                                          char* output, size_t output_size) {
  Erc7730AbiProgram program;
  Erc7730AbiCapture capture;
  if (!workflow || !output || output_size == 0 ||
      workflow->phase != ERC7730_WORKFLOW_COMPLETE ||
      !erc7730_program_loader_complete(&workflow->loader, &program) ||
      !erc7730_abi_stream_captured(&workflow->calldata, &capture))
    return false;
  const bool result =
      erc7730_format_raw(&program, &capture, output, output_size);
  memzero(&capture, sizeof(capture));
  return result;
}

bool erc7730_workflow_advance_display(Erc7730Workflow* workflow) {
  /* READY: the field showed a literal or container and captured nothing. */
  if (!workflow ||
      (workflow->phase != ERC7730_WORKFLOW_COMPLETE &&
       workflow->phase != ERC7730_WORKFLOW_READY) ||
      workflow->display_index == UINT16_MAX)
    return false;
  const bool batch = workflow->batch_active && batch_free(workflow) &&
                     workflow->field.kind == 13;
  const bool repeat =
      batch && workflow->batch_index + 1u < workflow->safe_batch.count;
  if (repeat)
    workflow->batch_index++;
  else if (batch) {
    workflow->batch_index = 0;
    workflow->batch_active = false;
  }
  memzero(workflow->label, sizeof(workflow->label));
  memzero(&workflow->field, sizeof(workflow->field));
  workflow->intent_part = 0;
  workflow->intent_parts = 0;
  workflow->intent_value = false;
  erc7730_abi_stream_clear(&workflow->calldata);
  workflow->phase = ERC7730_WORKFLOW_READY;
  workflow->display_stage = ERC7730_DISPLAY_INSTRUCTION;
  if (!repeat) workflow->display_index++;
  return erc7730_workflow_select_display(workflow, workflow->display_index);
}

bool erc7730_workflow_field_begin(Erc7730Workflow* workflow,
                                  const Erc7730Formatter* formatter) {
  if (!workflow || !formatter || !erc7730_cap_formatter(formatter) ||
      formatter->argument_count > ERC7730_FIELD_MAX_ARGUMENTS)
    return false;
  memzero(&workflow->field, sizeof(workflow->field));
  workflow->field.kind = formatter->kind;
  workflow->field.flags = formatter->flags;
  workflow->field.argument_count = formatter->argument_count;
  memcpy(workflow->field.arguments, formatter->arguments,
         formatter->argument_count * sizeof(formatter->arguments[0]));
  return true;
}

bool erc7730_workflow_captured(const Erc7730Workflow* workflow,
                               Erc7730AbiCapture* capture, uint8_t* cls) {
  Erc7730AbiProgram program;
  if (!workflow || !capture || !cls ||
      workflow->phase != ERC7730_WORKFLOW_COMPLETE ||
      !erc7730_program_loader_complete(&workflow->loader, &program) ||
      !erc7730_abi_stream_captured(&workflow->calldata, capture) ||
      capture->node >= program.node_count)
    return false;
  *cls = program.nodes[capture->node].kind;
  return true;
}

bool erc7730_workflow_inner_fetchable(const Erc7730Workflow* workflow) {
  if (!workflow) return false;
  const Erc7730Field* field = &workflow->field;
  return workflow->depth < ERC7730_EMBED_MAX_DEPTH &&
         !workflow->inner_refused && field->kind == 13 && field->has_inner &&
         field->has_address && field->inner_selector_length == 4 &&
         field->inner_length >= 4 && (field->inner_length - 4u) % 32u == 0;
}

bool erc7730_workflow_count_embedded(Erc7730Workflow* workflow) {
  if (!workflow || workflow->embedded_calls >= ERC7730_EMBED_MAX_CALLS)
    return false;
  workflow->embedded_calls++;
  return true;
}

/* Keep the two words of a whole ERC-20 transfer() or approve() located as an
 * inner call (its first bytes in `prefix`), for the device's own screens. */
static void note_token_words(Erc7730Field* field, const uint8_t* prefix,
                             size_t prefix_length) {
  static const uint8_t transfer[4] = {0xa9, 0x05, 0x9c, 0xbb};
  static const uint8_t approve[4] = {0x09, 0x5e, 0xa7, 0xb3};
  field->token_words = false;
  if (field->inner_length != 68 || prefix_length < 68 ||
      (memcmp(prefix, transfer, 4) != 0 && memcmp(prefix, approve, 4) != 0))
    return;
  for (size_t i = 4; i < 16; i++)
    if (prefix[i]) return;
  memcpy(field->approve_spender, prefix + 16, 20);
  memcpy(field->approval_amount, prefix + 36, 32);
  field->token_words = true;
}

bool erc7730_workflow_inner_token_call(const Erc7730Workflow* workflow) {
  if (!workflow) return false;
  const Erc7730Field* field = &workflow->field;
  /* As at top level (ethereum.c): no native value moves with the call, and
   * 0xEeee..EEeE is no token's contract. */
  for (size_t i = 0; field->has_value && i < 32; i++)
    if (field->value[i]) return false;
  size_t ee = 0;
  while (ee < 20 && field->address[ee] == 0xee) ee++;
  return field->kind == 13 && field->has_inner && field->has_address &&
         field->token_words && field->inner_length == 68 &&
         !workflow->safe_delegatecall && ee != 20;
}

bool erc7730_workflow_inner_empty_call(const Erc7730Workflow* workflow) {
  static const uint8_t nobody[20] = {0};
  if (!workflow) return false;
  const Erc7730Field* field = &workflow->field;
  const uint8_t* selector = workflow->identity.selector_or_type_hash;
  if (field->kind != 13 || !field->has_inner || !field->has_address ||
      field->inner_length != 0)
    return false;
  /* The value it moves is all of it: shown, or none by setup()'s code. */
  if (!field->has_value && !safe_setup_selector(selector)) return false;
  return memcmp(field->address, nobody, 20) == 0 ||
         ((workflow->typed_data || erc7730_safe_exec_selector(selector)) &&
          !workflow->safe_delegatecall);
}

/* The located payload is the signed `data` of this level's exec or setup(). */
static bool safe_data_bound(const Erc7730Workflow* workflow) {
  const uint32_t args = workflow->depth == 0 ? 0u : workflow->inner_offset + 4u;
  return workflow->safe_module_at != UINT32_MAX &&
         workflow->field.inner_offset == args + workflow->safe_module_at + 32u;
}

/* The contract running this level's call: the signed callee, or the typed
 * data's bound verifyingContract. */
static const uint8_t* level_contract(const Erc7730Workflow* workflow) {
  return workflow->typed_data || workflow->depth != 0 ? workflow->inner_to
                                                      : workflow->tx_to;
}

/* A Safe exec's embedded call is the signed one: callee and data must match,
 * and the value moved and the account making the call are the device's, not
 * the definition's. */
bool erc7730_workflow_safe_exec_field(Erc7730Workflow* workflow) {
  if (!workflow) return false;
  Erc7730Field* f = &workflow->field;
  const uint8_t* id = workflow->identity.selector_or_type_hash;
  const bool exec = workflow->typed_data ? eip712_stream_safe_tx_type(id)
                                         : erc7730_safe_exec_selector(id);
  const bool bound = f->has_inner && f->has_address &&
                     memcmp(f->address, workflow->safe_module_to, 20) == 0 &&
                     (workflow->typed_data || safe_data_bound(workflow));
  const bool setup = !workflow->typed_data && safe_setup_selector(id);
  if (bound && (exec || setup)) workflow->safe_reviewed = true;
  if (setup) {
    static const uint8_t nobody[20] = {0};
    /* With `to` == 0 setup() calls nothing: only an empty field may say so. */
    if (!workflow->safe_delegatecall)
      return f->has_inner && f->has_address && f->inner_length == 0 &&
             memcmp(f->address, nobody, 20) == 0;
    /* Its module call runs as the Safe, whatever the definition names. */
    memcpy(f->spender, level_contract(workflow), 20);
    f->has_spender = true;
    return true;
  }
  if (!exec) return true;
  if (!bound) return false;
  f->from_safe = workflow->typed_data || safe_exec_actor(id);
  memcpy(f->value, workflow->safe_module_call, 32);
  f->has_value = true;
  memcpy(f->spender, level_contract(workflow), 20);
  f->has_spender = true;
  return true;
}

/* A level that runs a call as the Safe may not end without having shown it.
 * (SafeTx typed data shows what its definition omits.) */
bool erc7730_workflow_safe_unshown(const Erc7730Workflow* workflow) {
  return workflow && !workflow->typed_data &&
         (workflow->safe_pays ||
          (!workflow->safe_reviewed &&
           (workflow->safe_delegatecall ||
            erc7730_safe_exec_selector(
                workflow->identity.selector_or_type_hash))));
}

static bool safe_batch_bound(const Erc7730Workflow* workflow) {
  const Erc7730Field* f = &workflow->field;
  if (memcmp(f->address, workflow->safe_module_to, 20) != 0) return false;
  /* SafeTx: `to` is member 0 of the message; only member 2, `data`, is ever
   * fed to the batch walker. */
  return workflow->typed_data || safe_data_bound(workflow);
}

/* A delegatecall may be expanded only for the pinned Safe MultiSend code,
 * and only after every packed entry was proven to be a CALL. No description
 * of an arbitrary callee can change delegatecall semantics. */
bool erc7730_workflow_safe_batch_call(Erc7730Workflow* workflow) {
  if (!workflow || (workflow->typed_root && !workflow->typed_data) ||
      !batch_free(workflow) || !workflow->safe_delegatecall ||
      !workflow->field.has_inner || !workflow->field.has_address ||
      !safe_batch_bound(workflow) ||
      !eip712_stream_safe_multisend(workflow->field.address,
                                    workflow->identity.chain_id) ||
      workflow->safe_batch.total != workflow->field.inner_length ||
      !safe_batch_finish(&workflow->safe_batch))
    return false;
  Erc7730Field* f = &workflow->field;
  const SafeBatch* b = &workflow->safe_batch;
  /* MultiSend 1.5.0 runs to == 0 as the Safe itself: never shown as 0x0. */
  static const uint8_t zero[20] = {0};
  if (memcmp(b->to, zero, 20) == 0) return false;
  memcpy(f->address, b->to, 20);
  memcpy(f->value, b->value, 32);
  f->has_value = true;
  /* Typed data replays the bytes leaf alone; calldata replays everything. */
  f->inner_offset = b->offset + (workflow->typed_data ? 0 : f->inner_offset);
  f->inner_length = b->length;
  f->inner_selector_length = b->prefix_length < 4 ? b->prefix_length : 4;
  memcpy(f->inner_selector, b->prefix, f->inner_selector_length);
  /* As erc7730_workflow_field_embedded(): an incomplete or dirty approval is
   * refused, and a whole one keeps its words for the device's own screen. */
  if (b->prefix_length >= 4 && ethereum_isAllowanceSelector(b->prefix, 4)) {
    if (b->prefix_length < SAFE_BATCH_CALL_PREFIX) return false;
    for (size_t i = 4; i < 16; i++)
      if (b->prefix[i]) return false;
    memcpy(f->approve_spender, b->prefix + 16, 20);
    memcpy(f->approval_amount, b->prefix + 36, 32);
  }
  note_token_words(f, b->prefix, b->prefix_length);
  workflow->safe_delegatecall = false;
  workflow->batch_active = true;
  workflow->batch_depth = workflow->depth;
  return true;
}

bool erc7730_workflow_begin_fetch(Erc7730Workflow* workflow, uint8_t depth) {
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_READY) return false;
  if (depth == workflow->depth + 1u) {
    if (!erc7730_workflow_inner_fetchable(workflow)) return false;
    /* What restores this level, whichever way the inner call ends. */
    Erc7730EmbedFrame* frame = &workflow->frames[workflow->depth];
    memcpy(frame->definition_id, workflow->identity.definition_id, 32);
    if (workflow->depth != 0) {
      Erc7730EmbedContext* context = &workflow->contexts[workflow->depth - 1u];
      context->inner_offset = workflow->inner_offset;
      context->inner_length = workflow->inner_length;
      memcpy(context->to, workflow->inner_to, 20);
      memcpy(context->value, workflow->inner_value, 32);
      memcpy(context->from, workflow->inner_from, 20);
    }
    frame->resume = workflow->display_index;
    frame->iteration_begin = workflow->iteration_begin;
    frame->iteration_end = workflow->iteration_end;
    frame->iteration_index = workflow->iteration_index;
    frame->iteration_count = workflow->iteration_count;
    frame->iterating = workflow->iterating;
    frame->identity_confirmed = workflow->identity_confirmed;
    frame->intent_confirmed = workflow->intent_confirmed;
    frame->safe_delegatecall = workflow->safe_delegatecall;
    frame->safe_reviewed = workflow->safe_reviewed;
    frame->from_safe = workflow->field.from_safe;
    frame->tier = erc7730_workflow_tier(workflow);
  } else if (workflow->depth == 0 || depth + 1u != workflow->depth) {
    return false;
  }
  workflow->fetch_depth = depth;
  workflow->fetch_offset = 0;
  workflow->fetch_total = 0;
  workflow->phase = ERC7730_WORKFLOW_FETCH;
  return true;
}

Erc7730CatalogResult erc7730_workflow_fetch_feed(
    Erc7730Workflow* workflow, const EthereumClearSignDefinitionChunk* chunk,
    bool* complete, bool* none) {
  if (complete) *complete = false;
  if (none) *none = false;
  if (!workflow || !chunk || !complete || !none ||
      workflow->phase != ERC7730_WORKFLOW_FETCH ||
      chunk->definition_id.size != 32 ||
      chunk->offset != workflow->fetch_offset ||
      chunk->data.size > ERC7730_TRANSPORT_CHUNK_MAX) {
    fail(workflow);
    return ERC7730_CATALOG_BAD_SEQUENCE;
  }
  const bool descend = workflow->fetch_depth > workflow->depth;
  if (chunk->offset == 0 && chunk->total_length == 0 && chunk->data.size == 0 &&
      descend) {
    /* No inner definition. Nothing was streamed, so this level's definition
     * is still the preloaded one. */
    *none = true;
    workflow->phase = ERC7730_WORKFLOW_READY;
    return ERC7730_CATALOG_COMPLETE;
  }
  /* The level above must come back byte for byte: same id. */
  if (chunk->data.size == 0 ||
      (!descend && memcmp(chunk->definition_id.bytes,
                          workflow->frames[workflow->fetch_depth].definition_id,
                          32) != 0) ||
      (workflow->fetch_total != 0 &&
       chunk->total_length != workflow->fetch_total)) {
    fail(workflow);
    return ERC7730_CATALOG_BAD_SEQUENCE;
  }
  uint32_t next_offset = 0;
  const Erc7730CatalogResult result = erc7730_catalog_preload_chunk(
      chunk->definition_id.bytes, chunk->offset, chunk->total_length,
      chunk->data.bytes, chunk->data.size, &next_offset, complete);
  /* An inner definition that shows @.value needs the value from the signed
   * calldata; with no amountPath there is none to show, only a default. */
  const bool unsourced_value = result == ERC7730_CATALOG_COMPLETE &&
                               !workflow->field.has_value &&
                               erc7730_catalog_preloaded_reads_value();
  if (descend && (result == ERC7730_CATALOG_BAD_PROGRAM ||
                  result == ERC7730_CATALOG_UNTRUSTED || unsourced_value)) {
    /* The device cannot clear-sign this inner call, and refuses it: the
     * caller ends the review (the slot now holds nothing). */
    erc7730_catalog_clear_preload();
    if (complete) *complete = false;
    workflow->inner_refused = true;
    return ERC7730_CATALOG_MORE;
  }
  if (result != ERC7730_CATALOG_MORE && result != ERC7730_CATALOG_COMPLETE) {
    fail(workflow);
    return result;
  }
  workflow->fetch_total = chunk->total_length;
  workflow->fetch_offset = next_offset;
  return result;
}

bool erc7730_workflow_fetch_complete(Erc7730Workflow* workflow) {
  Erc7730CatalogIdentity identity;
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_FETCH ||
      !erc7730_catalog_preloaded(&identity)) {
    memzero(&identity, sizeof(identity));
    fail(workflow);
    return false;
  }
  bool bound;
  if (workflow->fetch_depth > workflow->depth) {
    /* H8: the inner definition is for this chain, this callee and this
     * selector, all read from the signed calldata. */
    bound = erc7730_catalog_matches_calldata(
        &identity, workflow->identity.chain_id, workflow->field.address,
        workflow->field.inner_selector);
    if (bound) {
      /* ERC-7730: inside the inner call @.to is the callee, @.value the value
       * it moves (without one, an inner definition that shows it was refused
       * in erc7730_workflow_fetch_feed) and @.from whose authority it runs
       * with (none: the contract making the call). */
      memcpy(workflow->inner_from,
             workflow->field.has_spender ? workflow->field.spender
                                         : level_contract(workflow),
             20);
      workflow->inner_offset = workflow->field.inner_offset;
      workflow->inner_length = workflow->field.inner_length;
      memcpy(workflow->inner_to, workflow->field.address, 20);
      memzero(workflow->inner_value, sizeof(workflow->inner_value));
      if (workflow->field.has_value)
        memcpy(workflow->inner_value, workflow->field.value, 32);
      workflow->depth = workflow->fetch_depth;
      workflow->typed_data = false;
      if (identity.tier < workflow->review_tier)
        workflow->review_tier = identity.tier;
      if (!identity.root_signed) workflow->root_signed = false;
      workflow->identity_confirmed = false;
      workflow->intent_confirmed = false;
      workflow->calldata_validated = false;
      workflow->resuming = false;
      workflow->safe_delegatecall = false;
      workflow->safe_reviewed = false;
      workflow->iterating = false;
      workflow->iteration_begin = 0;
      workflow->iteration_end = 0;
      workflow->iteration_index = 0;
      workflow->iteration_count = 0;
    }
  } else {
    Erc7730EmbedFrame* frame = &workflow->frames[workflow->fetch_depth];
    bound = memcmp(identity.definition_id, frame->definition_id, 32) == 0;
    if (bound) {
      /* Resume after the field that held the inner call, in the iteration
       * it was in. */
      workflow->depth = workflow->fetch_depth;
      workflow->typed_data = workflow->typed_root && workflow->depth == 0;
      workflow->display_index = frame->resume;
      workflow->identity_confirmed = frame->identity_confirmed;
      workflow->intent_confirmed = frame->intent_confirmed;
      workflow->safe_delegatecall = frame->safe_delegatecall;
      workflow->safe_reviewed = frame->safe_reviewed;
      workflow->iterating = frame->iterating;
      workflow->iteration_begin = frame->iteration_begin;
      workflow->iteration_end = frame->iteration_end;
      workflow->iteration_index = frame->iteration_index;
      workflow->iteration_count = frame->iteration_count;
      if (workflow->depth != 0) {
        Erc7730EmbedContext* context =
            &workflow->contexts[workflow->depth - 1u];
        workflow->inner_offset = context->inner_offset;
        workflow->inner_length = context->inner_length;
        memcpy(workflow->inner_to, context->to, 20);
        memcpy(workflow->inner_value, context->value, 32);
        memcpy(workflow->inner_from, context->from, 20);
        memzero(context, sizeof(*context));
      } else {
        workflow->inner_offset = 0;
        workflow->inner_length = 0;
        memzero(workflow->inner_to, sizeof(workflow->inner_to));
        memzero(workflow->inner_value, sizeof(workflow->inner_value));
        memzero(workflow->inner_from, sizeof(workflow->inner_from));
        if (workflow->typed_data) {
          Eip712DomainFacts facts;
          bound = eip712_stream_domain_facts(&facts) &&
                  facts.has_verifying_contract;
          if (bound) memcpy(workflow->inner_to, facts.verifying_contract, 20);
          memzero(&facts, sizeof(facts));
        }
      }
      workflow->calldata_validated = true;
      workflow->resuming = true;
      memzero(frame, sizeof(*frame));
    }
  }
  if (!bound) {
    memzero(&identity, sizeof(identity));
    fail(workflow);
    return false;
  }
  memzero(&workflow->field, sizeof(workflow->field));
  memzero(workflow->label, sizeof(workflow->label));
  memzero(workflow->intent, sizeof(workflow->intent));
  workflow->display_stage = ERC7730_DISPLAY_NONE;
  const bool started = begin_replay(workflow, &identity);
  memzero(&identity, sizeof(identity));
  return started;
}

bool erc7730_workflow_field_embedded(Erc7730Workflow* workflow) {
  Erc7730AbiCapture capture;
  uint8_t cls = 0;
  if (!workflow || workflow->field.kind != 13 ||
      workflow->field.pending_role != 1 || workflow->field.has_inner ||
      !workflow->calldata.capture_locate ||
      !erc7730_workflow_captured(workflow, &capture, &cls) ||
      cls != ERC7730_CLASS_BYTES ||
      capture.length > ERC7730_ABI_LOCATE_PREFIX ||
      workflow->calldata.located_length > UINT32_MAX ||
      workflow->calldata.located_offset > UINT32_MAX) {
    memzero(&capture, sizeof(capture));
    return false;
  }
  Erc7730Field* field = &workflow->field;
  /* An inner allowance call (approve(), increaseAllowance() or
   * increaseApproval()) gets the top-level policy (ethereum.c): a dirty
   * spender word is refused, and an amount of 2^255 or more signs only after
   * the UNLIMITED warning. */
  if (capture.length >= 4 && ethereum_isAllowanceSelector(capture.data, 4)) {
    if (capture.length < 68) {
      memzero(&capture, sizeof(capture));
      return false;
    }
    for (size_t i = 4; i < 16; i++) {
      if (capture.data[i] != 0) {
        memzero(&capture, sizeof(capture));
        return false;
      }
    }
    memcpy(field->approve_spender, capture.data + 16, 20);
    memcpy(field->approval_amount, capture.data + 36, 32);
  }
  const size_t selector_length = capture.length < 4 ? capture.length : 4;
  memcpy(field->inner_selector, capture.data, selector_length);
  field->inner_selector_length = (uint8_t)selector_length;
  /* The located payload's offset is within this level's arguments; keep it
   * within the outer arguments, which every pass replays. */
  const uint32_t base = workflow->depth == 0 ? 0u : workflow->inner_offset + 4u;
  if (workflow->calldata.located_offset > UINT32_MAX - base) {
    memzero(&capture, sizeof(capture));
    return false;
  }
  field->inner_length = (uint32_t)workflow->calldata.located_length;
  field->inner_offset = base + (uint32_t)workflow->calldata.located_offset;
  note_token_words(field, capture.data, capture.length);
  field->has_inner = true;
  memzero(&capture, sizeof(capture));
  return true;
}

bool erc7730_workflow_field_value(Erc7730Workflow* workflow, uint8_t cls,
                                  const uint8_t* value, size_t value_len) {
  if (!workflow || !value) return false;
  Erc7730Field* field = &workflow->field;
  const uint8_t role = field->pending_role;
  if (field->kind == 1 || field->kind == 10 ||
      !erc7730_cap_value(field->kind, role, cls))
    return false;
  if (field->kind == 13) {
    /* callee, value and authority of an embedded call */
    if (role == 17) {
      if (value_len != 32 || field->has_value) return false;
      memcpy(field->value, value, 32);
      field->has_value = true;
      return true;
    }
    uint8_t* out = role == 15 ? field->address : field->spender;
    bool* has = role == 15 ? &field->has_address : &field->has_spender;
    if (*has || (value_len != 20 && value_len != 32)) return false;
    if (value_len == 32) {
      for (size_t i = 0; i < 12; i++)
        if (value[i] != 0) return false;
      value += 12;
    }
    memcpy(out, value, 20);
    *has = true;
    return true;
  }
  switch (role) {
    case 1: /* the value: a 32-byte word */
      if (value_len != 32 || field->has_value) return false;
      memcpy(field->value, value, 32);
      field->value_class = cls;
      field->has_value = true;
      return true;
    case 2: /* tokenAmount token */
      /* A bytes token: the first (or under V3_PATH_LAST the last) token of
       * a packed V3 path. */
      if (cls != ERC7730_CLASS_BYTES &&
          (field->flags & ERC7730_FORMATTER_FLAG_V3_PATH_LAST) != 0)
        return false;
      if (cls == ERC7730_CLASS_BYTES) {
        if (field->has_address || workflow->typed_data ||
            !uniswap_v3_path_token(
                value, value_len,
                (field->flags & ERC7730_FORMATTER_FLAG_V3_PATH_LAST) != 0,
                field->address))
          return false;
        field->has_address = true;
        return true;
      }
      /* fall through */
    case 3: /* nftName collection: a word from calldata, or 20 bytes */
      if (field->has_address || (value_len != 20 && value_len != 32))
        return false;
      if (value_len == 32) {
        for (size_t i = 0; i < 12; i++)
          if (value[i] != 0) return false;
        value += 12;
      }
      memcpy(field->address, value, 20);
      field->has_address = true;
      return true;
    case 4: /* unit decimals: one byte */
      if (value_len != 1) return false;
      field->decimals = value[0];
      return true;
    case 6: /* unit prefix: shown exactly either way */
      return value_len == 1;
    case 7: { /* the threshold: a minimal big-endian literal */
      if (!field->has_value || value_len == 0 || value_len > 32) return false;
      uint8_t threshold[32] = {0};
      memcpy(threshold + 32 - value_len, value, value_len);
      field->threshold_reached = memcmp(field->value, threshold, 32) >= 0;
      memzero(threshold, sizeof(threshold));
      return true;
    }
    default:
      return false;
  }
}

bool erc7730_workflow_field_matches_tx_value(Erc7730Workflow* workflow) {
  if (!workflow || workflow->typed_data) return false;
  const Erc7730Field* field = &workflow->field;
  if ((field->flags & ERC7730_FORMATTER_FLAG_TX_VALUE) == 0 ||
      field->kind != 2 || !field->has_value)
    return false;
  uint8_t value[32];
  bool known = true;
  if (workflow->depth != 0) {
    memcpy(value, workflow->inner_value, 32);
  } else {
    EthereumSignTx tx;
    known = erc7730_tx_continuation_restore(&workflow->continuation, &tx) &&
            tx.value.size <= 32;
    if (known) {
      memzero(value, sizeof(value));
      memcpy(value + 32 - tx.value.size, tx.value.bytes, tx.value.size);
    }
    memzero(&tx, sizeof(tx));
  }
  const bool matches = known && memcmp(value, field->value, 32) == 0;
  memzero(value, sizeof(value));
  if (matches && workflow->depth == 0) workflow->value_bound = true;
  return matches;
}

bool erc7730_workflow_value_bound(const Erc7730Workflow* workflow) {
  return workflow && workflow->value_bound && workflow->signing_pass &&
         !workflow->typed_data && workflow->depth == 0 &&
         workflow->phase == ERC7730_WORKFLOW_CALLDATA &&
         erc7730_workflow_certified(workflow);
}

uint16_t erc7730_workflow_intent_parts(const Erc7730Workflow* workflow) {
  return workflow && workflow->selection_kind == ERC7730_SELECTION_DISPLAY &&
                 workflow->selection.display.complete
             ? workflow->selection.display.intent_parts
             : 0;
}

bool erc7730_workflow_resume_field(Erc7730Workflow* workflow) {
  if (!workflow || workflow->phase != ERC7730_WORKFLOW_COMPLETE) return false;
  erc7730_abi_stream_clear(&workflow->calldata);
  workflow->phase = ERC7730_WORKFLOW_READY;
  return true;
}

void erc7730_workflow_abort(Erc7730Workflow* workflow) {
  if (!workflow) return;
  if (workflow->phase != ERC7730_WORKFLOW_IDLE) {
    erc7730_catalog_clear_preload();
    signed_metadata_tokens_clear();
  }
  memzero(workflow, sizeof(*workflow));
}
