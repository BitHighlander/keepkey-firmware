#!/usr/bin/env python3
"""Build fail-closed, self-binding presign evidence."""

import ast
import datetime
from functools import lru_cache
import glob
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
REPORT_GENERATOR = (
    ROOT / "deps" / "python-keepkey" / "scripts" /
    "generate-test-report.py"
)
REPORT_DIR = ROOT / "test-report"
REPORT_PDF = REPORT_DIR / "test-report.pdf"
MONERO_REPORT_GENERATOR = ROOT / "scripts" / "monero-report.py"
MERGED_JUNIT = REPORT_DIR / "junit-merged.xml"
BTC_MERGED_JUNIT = REPORT_DIR / "junit-merged-bitcoin-only.xml"

BASE_REQUIRED_CASES = {
    "DiceCeremonyPrivacy.Mixed128DerivationAndDevicePagesUseIndependentFixture",
    "DiceCeremonyPrivacy.Mixed256DerivationAndDevicePagesUseIndependentFixture",
    "DiceCeremonyPrivacy.Only128DerivationAndDevicePagesUseIndependentFixture",
    "DiceCeremonyPrivacy.Only256DerivationAndDevicePagesUseIndependentFixture",
    "DiceCeremonyPrivacy.AbortAtEveryPhaseWipesAndAllowsOrdinaryRestart",
    "DiceCeremonyPrivacy.AbortClearsCanvasBeforeDiagnosticsResume",
    "test_msg_resetdevice.TestDeviceReset.test_reset_device_dice_mixed_is_verifiable",
    "test_msg_resetdevice.TestDeviceReset.test_reset_device_dice_only_is_verifiable",
    "test_p02_transport.TestP02Transport.test_mixed_entropy_pages_remain_private_and_cancel_clears_state",
    "Ethereum.StructuredEip712IsDisabledForPointRelease",
    "Recovery.DeleteKeepsTypedCipherCharactersNotTheCurrentMapping",
    "Storage.LegacyLanguageIsBoundedAndTerminated",
    "Storage.TruncatedLegacyCacheDoesNotMutateDestination",
    "EmulatorLifecycle.OverflowPreservesUnreadFramesAndRetriesDroppedFrame",
    "EmulatorLifecycle.ConcurrentCaptureNeverTearsOrReordersUnreadSlots",
    "EmulatorLifecycle.ShutdownStopsPollThreadAndAllowsRestart",
    "EmulatorLifecycle.ShutdownWakesConfirmationWaitingForHostDecision",
    "ReviewHandlers.ResetCancellationClearsScratchBeforeAndAfterFormatting",
    "ReviewHandlers.ResetWithoutBackupCommitsAndClearsScratch",
    "ReviewHandlers.ResetBackupCommitsAllStrengthsAndClearsScratch",
    "SetupCeremony.AbortScrubsEveryByteOfSharedMnemonicDisplayScratch",
    "test_msg_recoverydevice_cipher.TestDeviceRecovery."
    "test_unknown_word_count_failure_aborts_recovery",
    "test_p03_recovery.TestP03Recovery.test_non_word_failure_names_the_word",
    "test_p03_recovery.TestP03Recovery."
    "test_non_word_last_word_is_named_not_blamed_on_cipher",
    "test_p03_recovery.TestP03Recovery.test_recovery_checksum_failure_is_named",
    "test_p03_recovery.TestP03Recovery.test_dry_run_checksum_failure_is_named",
    "test_p03_recovery.TestP03Recovery."
    "test_dry_run_valid_other_wallet_is_not_a_checksum_failure",
}

# Bitcoin-only must pass the base controls too. Its set is BASE_REQUIRED_CASES
# minus the cases below, each absent from that product by design; the chain
# sets (RIPPLE/EVM/OSMOSIS/HIVE) are full-only and never apply to it.
BITCOIN_ONLY_EXCLUDED_BASE_CASES = dict(
    [("Ethereum.StructuredEip712IsDisabledForPointRelease",
      "Ethereum is compiled out of bitcoin-only; the native case does not exist")] +
    [("EmulatorLifecycle." + name,
      "emulator harness, run once by python-dylib-tests on the full build")
     for name in (
         "OverflowPreservesUnreadFramesAndRetriesDroppedFrame",
         "ConcurrentCaptureNeverTearsOrReordersUnreadSlots",
         "ShutdownStopsPollThreadAndAllowsRestart",
         "ShutdownWakesConfirmationWaitingForHostDecision")])
BITCOIN_ONLY_REQUIRED_CASES = (
    BASE_REQUIRED_CASES - set(BITCOIN_ONLY_EXCLUDED_BASE_CASES))

RIPPLE_REQUIRED_CASES = {"Ripple.TruncatedBufferFailsWithoutWritingPastEnd"}

EVM_REQUIRED_CASES = {
    "Ethereum.TransferAmountUsesTheRequestsSigningChain",
    "test_msg_ethereum_signtx_xfer.TestMsgEthereumSigntx."
    "test_transfer_review_uses_signing_chain_asset",
}

OSMOSIS_REQUIRED_CASES = {
    "Osmosis.RequiredValuesRejectEmptyAndNonDecimalAmounts",
    "test_msg_osmosis_validation.TestOsmosisValidation."
    "test_present_but_empty_amount_is_rejected_as_invalid",
    "test_msg_osmosis_validation.TestOsmosisValidation."
    "test_ibc_omitted_amount_and_receiver_are_rejected_before_review",
}

OSMOSIS_LEGACY_REQUIRED_CASES = {
    "Osmosis.RequiredValuesRejectEmptyAndNonDecimalAmounts",
    "test_msg_osmosis_validation.TestOsmosisValidation."
    "test_present_but_empty_amount_is_rejected_before_review",
    "test_msg_osmosis_validation.TestOsmosisValidation."
    "test_ibc_omitted_amount_and_receiver_are_rejected_before_review",
}

_STACK07 = "test_stack07_regressions."
_STACK07_COINTABLE = (
    _STACK07 + "TestStack07CoinTableReuse."
    "test_cointable_response_reuses_decoded_request_without_truncation")
_STACK07_EVM = [_STACK07 + "TestStack07Regressions." + name for name in (
    "test_advanced_mode_off_refuses_preload",
    "test_all_typed_fields_are_reviewed_and_signature_is_unchanged",
    "test_calldata_signing_replay_change_is_refused",
    "test_calldata_signing_replay_succeeds_with_arguments",
    "test_certified_approval_runs_the_allowance_policy",
    "test_declining_source_intent_or_either_field_aborts",
    "test_domain_name_version_and_salt_mismatches_are_refused",
    "test_early_typed_failure_clears_preload",
    "test_empty_message_requires_explicit_consent",
    "test_failed_certified_domain_clears_preload",
    "test_intent_only_typed_definition_still_requires_source_and_intent",
    "test_selector_only_call_signs_after_certified_intent",
    "test_tampered_envelope_signature_is_refused_at_preload",
    "test_typed_replay_change_is_refused",
    "test_unknown_signer_is_refused_at_preload",
    "test_verifying_contract_mismatch_is_refused_before_certified_review",
    "test_domain_only_signature_refuses_certified_preload",
    "test_dirty_approval_spender_word_is_refused_before_any_screen",
    "test_preload_survives_get_features_and_is_discarded_by_initialize",
    "test_non_ascii_intent_is_escaped_not_drawn_as_glyphs",
)]
_ADDITIVE = [
    "test_msg_ethereum_clearsign_additive.TestClearSignAdditiveInvariant." + name
    for name in (
        "test_failed_signature_falls_back_to_the_unverified_review",
        "test_no_runtime_slot_can_reach_the_suppression_branch",
        "test_no_slot_verifies_without_a_runtime_load",
        "test_successful_decode_still_runs_the_raw_review",
        "test_v2_schema_decode_still_runs_the_raw_review",
    )]
_SESSION = "test_msg_session_trust_lifetime.TestSessionTrustLifetime."
_SESSION_BOTH = [_SESSION + "test_advanced_mode_survives_initialize_but_not_clear_session"]
_SESSION_FULL = [_SESSION + name for name in (
    "test_disabling_advanced_mode_revokes_the_signer",
    "test_signer_dropped_by_clear_session",
    "test_signer_dropped_by_initialize",
)]
_RIPPLE = [
    "test_msg_ripple_sign_tx.TestMsgRippleSignTx." + name for name in (
        "test_memo_length_prefix_boundaries",
        "test_ripple_sign_invalid_fee",
        "test_sign",
        "test_sign_with_thorchain_memo",
    )]
_STACK09_SLOT = (
    "test_stack09_integration.TestAuthenticatorSlotIntegration."
    "test_account_slot_text_cannot_wrap_or_ignore_suffixes")
_STACK10_EVM = [
    "test_stack10_regressions.TestStack10Disclosure." + name for name in (
        "test_cancel_every_disclosure_page_then_retry",
        "test_contract_substitution_changes_review_and_signature",
        "test_exact_raw_values_contract_and_counterparty",
        "test_noncanonical_transfers_keep_advanced_raw_fallback",
        "test_padded_zero_value_keeps_exact_token_review",
        "test_transfer_account_keeps_raw_review_and_recipient_binding",
        "test_transfer_account_padded_zero_keeps_contract_review",
        "test_transfer_account_rejects_noncanonical_total_length",
        "test_unlimited_approval_warns_and_standard_transfer_signs_in_both_modes",
    )]

_STACK12_HIVE = [
    "test_stack12_regressions.TestStack12Hive." + name for name in (
        "test_account_authorities_ignore_host_keys_and_cancel",
        "test_account_create_shows_every_new_key_and_index",
        "test_all_operations_reject_malformed_domains_before_consent",
        "test_complete_memo_and_each_consent_cancellation",
        "test_custom_domain_is_disclosed_and_cancellable",
        "test_invalid_amounts_and_labels_before_consent",
    )]
HIVE_REQUIRED_CASES = {
    "Hive.TransferAssetShownIsAssetSigned",
    "Hive.TransferRejectsUnsupportedAssetsAndUntruncatedPrecision",
    "Hive.AllSigningOperationsRejectMalformedExplicitChainIds",
    "Hive.TransferRejectsInvalidAmountAndAccountLabels",
    "Hive.AccountCreateBytesMatchIndependentGrapheneLayout",
    "Hive.AccountCreateShowsEveryNewKeyInFull",
    "Hive.AccountUpdateBytesMatchIndependentGrapheneLayout",
}

# Dedicated contract suites run as separate pytest invocations. Each file and
# each named case is REQUIRED with an exact status per product, so deleting a
# CI step, a test, or a variant leg cannot go unnoticed. Bitcoin-only must
# SKIP the EVM/XRP contracts: a pass there would mean the product exposes them.
_STACK13_ENTROPY = [
    "test_block13_entropy.TestBlock13Entropy." + name for name in (
        "test_byte_budget_clamps_sizes_and_survives_session_changes",
        "test_initialized_locked_device_keeps_confirmation_and_budget",
        "test_missing_required_size_fails_decode_without_spending_budget",
        "test_recovery_refuses_entropy_preserves_cipher_and_budget",
        "test_reset_refuses_entropy_without_consuming_pending_ack",
    )]

CONTRACT_JUNIT = {
    "junit-stack12.xml": {
        "full": dict((case, "pass") for case in _STACK12_HIVE),
        "bitcoin-only": dict((case, "skip") for case in _STACK12_HIVE),
    },
    "junit-stack09-integration.xml": {
        "full": {_STACK09_SLOT: "pass"},
        "bitcoin-only": {_STACK09_SLOT: "pass"},
    },
    "junit-stack10.xml": {
        "full": dict((case, "pass") for case in _STACK10_EVM),
        "bitcoin-only": dict((case, "skip") for case in _STACK10_EVM),
    },
    "junit-stack13.xml": {
        variant: dict((case, "pass") for case in _STACK13_ENTROPY)
        for variant in ("full", "bitcoin-only")
    },
    "junit-stack07.xml": {
        "full": dict([(_STACK07_COINTABLE, "pass")] +
                     [(case, "pass") for case in _STACK07_EVM]),
        "bitcoin-only": dict([(_STACK07_COINTABLE, "pass")] +
                             [(case, "skip") for case in _STACK07_EVM]),
    },
    "junit-stack06-contracts.xml": {
        "full": dict((case, "pass") for case in
                     _ADDITIVE + _SESSION_BOTH + _SESSION_FULL + _RIPPLE),
        "bitcoin-only": dict(
            [(case, "pass") for case in _SESSION_BOTH] +
            [(case, "skip") for case in _ADDITIVE + _SESSION_FULL + _RIPPLE]),
    },
}
CONTRACT_JUNIT_DIRS = {
    "full": Path("test-reports") / "python-keepkey",
    "bitcoin-only": Path("test-reports") / "bitcoin-only" / "python-keepkey",
}

# Native identities are fixed independently of discovery and test counts. A
# nonempty firmware.xml must not certify a build that dropped an owned source
# file, one parameterized chain, or the original empty-character regression.
_BLOCK13_NATIVE_BOTH = {
    "AutoLockProgress.EmptyRecoveryCharacterAbortsWithoutRenewingDeadline",
} | {
    "Block13Confirmation." + name for name in (
        "UnknownAndMalformedTinyPacketsUnwindSigningOnce",
        "DeclineCancelAndInitializeDoNotSignAndAllowRetry",
        "RecoveryRejectionRestoresCipherAndPreservesProgress",
        "RecoveryRedrawDoesNotRenewDeadlineOrResurrectAfterLock",
        "AcceptedRecoveryStartRenewsThenEventuallyExpires",
        "DeclinedRecoveryStartDoesNotRenewDeadline",
        "PollingPreservesVisibleCipherAndAnimationProgress",
    )
} | {
    "Block13Entropy." + name for name in (
        "NewerNormalBandWalletRequiresConsent",
        "NewerBitcoinBandWalletRequiresConsent",
        "PendingResetRejectsWithoutRenewingDeadline",
        "NewerNormalBandRefusesAllWalletCreationUntilWipe",
        "NewerBitcoinBandRefusesAllWalletCreationUntilWipe",
        "ActiveRecoveryRejectsAndPreservesCipherUntilDeadline",
        "MissingSizeFailsDecodeAndZeroDoesNotRenewDeadline",
    )
} | {
    "Block13ResetProgress." + name for name in (
        "InitialRequestRenewsThenPollingExpires",
        "AcceptedPinAfterIdleLockHoldsThroughNextTick",
        "EntropyReplyAdvancesOnceIncludingAbsentAndEmpty",
        "InvalidInitialRequestDoesNotRenew",
    )
}
_BLOCK13_NATIVE_FULL_ONLY = {
    "Block13ResetProgress.GenericTendermintWireSurfaceRemainsUnmapped",
} | {
    "Block13OsmosisWire." + name for name in (
        "SendDisplaysFormattedAmount",
        "SendAcceptsCanonicalUint64BoundaryAndZero",
        "SendRejectsOverflowAndNoncanonicalBeforeReview",
        "MissingAmountAndInvalidDenomFailBeforeReview",
        "StakingShowsAddressesAndAmountOrRewards",
        "RedelegateShowsAmountAndValidators",
        "IbcTransferShowsAmountAndRoute",
        "PoolWithdrawalShowsBothMinimaAndShares",
        "SwapAndPoolAmountsRemainWiderThanUint64",
        "NonNativeDenominationsAreNotCappedAtUint64",
        "NativeDenominationStaysCappedForWideAmounts",
    )
} | {
    "Chains/Block13CoinProgress.%s/%s" % (case, chain)
    for case in (
        "ChangePinEndsProgress",
        "AcceptedInitialRequestRenewsDeadline",
        "InvalidInitialRequestCannotRenewDeadline",
        "AcceptedContinuationsDeferThenPollingExpires",
        "EmptyAndInvalidContinuationsAbortWithoutRenewal",
        "DeclinedContinuationCannotRenewAndFreshRetryWorks",
    )
    for chain in (
        "Cosmos", "Osmosis", "Thorchain", "Mayachain", "TendermintDirectHandler",
    )
}
BLOCK13_NATIVE_CASES = {
    "full": _BLOCK13_NATIVE_BOTH | _BLOCK13_NATIVE_FULL_ONLY,
    "bitcoin-only": _BLOCK13_NATIVE_BOTH,
}
NATIVE_CONTRACT_JUNIT = {
    "full": Path("test-reports") / "firmware-unit" / "firmware.xml",
    "bitcoin-only": (Path("test-reports") / "bitcoin-only" /
                     "firmware-unit" / "firmware.xml"),
}

# These are the actual product guards, not arbitrary reasons for missing tests.
CONTRACT_SKIP_REASONS = dict(
    [(case, "Hive signing is unavailable in bitcoin-only firmware")
     for case in _STACK12_HIVE] +
    [(case, "Stack 10 EVM signing is absent from bitcoin-only")
     for case in _STACK10_EVM] +
    [(case, "Stack 07 EVM contracts are intentionally absent from bitcoin-only")
     for case in _STACK07_EVM] +
    [(case, "EthereumTxMetadata not supported by this firmware build")
     for case in _ADDITIVE] +
    [(case, "Full feature firmware required to run this test")
     for case in _SESSION_FULL + _RIPPLE])

CAPABILITY_SKIP_PREFIX = (
    "Staged release tree does not yet provide capability: "
)

# The only contract cases a staged block may skip, each for its own capability.
CONTRACT_CAPABILITY = dict(
    [(case, "evm-tx-metadata") for case in _ADDITIVE] +
    [(case, "erc7730-runtime-review") for case in _STACK07_EVM] +
    [(case, "evm-unknown-token-review") for case in _STACK10_EVM] +
    [(case, "hive-release-review") for case in _STACK12_HIVE] +
    [(case, "session-trust-lifetime") for case in _SESSION_BOTH + _SESSION_FULL] +
    [(case, "ripple-memo-policy") for case in _RIPPLE
     if case.endswith(("_memo_length_prefix_boundaries", "_with_thorchain_memo"))])

# Native controls a staged block may omit entirely, each for its own capability.
NATIVE_CAPABILITY = dict(
    [(case, "osmosis-wire-guards") for case in _BLOCK13_NATIVE_FULL_ONLY
     if case.startswith("Block13OsmosisWire.")] +
    [(case, "tendermint-progress") for case in _BLOCK13_NATIVE_FULL_ONLY
     if not case.startswith("Block13OsmosisWire.")])


def fail(message):
    raise RuntimeError(message)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git(*args):
    return subprocess.check_output(
        ["git"] + list(args), cwd=str(ROOT), text=True).strip()


def case_status(testcase):
    if testcase.find("failure") is not None:
        return "fail"
    if testcase.find("error") is not None:
        return "error"
    # GoogleTest disables a test or suite by a DISABLED_ name prefix. Match
    # only that prefix, so parameter text such as test_x[DISABLED_Y] stays.
    disabled_name = any(part.startswith("DISABLED_") for part in
                        re.split(r"[./]", testcase.get("classname", "")) +
                        [testcase.get("name", "")])
    if (testcase.get("status", "run") != "run" or testcase.get("result", "completed") != "completed"
            or testcase.get("disabled", "false") not in ("false", "0") or disabled_name):
        if testcase.find("skipped") is None:
            ET.SubElement(testcase, "skipped")
    if testcase.find("skipped") is not None:
        return "skip"
    return "pass"


def merge_junit(paths, output=None, input_root=None):
    root = ET.Element("testsuites")
    cases = []
    inputs = []
    for path in paths:
        try:
            parsed = ET.parse(path)
        except ET.ParseError as exc:
            fail("malformed JUnit %s: %s" % (path, exc))
        source_root = parsed.getroot()
        suites = [source_root] if source_root.tag == "testsuite" else source_root.findall("testsuite")
        if not suites:
            fail("JUnit contains no suites: %s" % path)
        root.extend(suites)
        # Count exactly what is serialized: a case outside these suites
        # (such as one inside a nested <testsuites>) would be dropped.
        serialized = [case for suite in suites for case in suite.iter("testcase")]
        if len(serialized) != len(list(source_root.iter("testcase"))):
            fail("JUnit testcase outside a top-level suite: %s" % path)
        for testcase in serialized:
            status = case_status(testcase)
            skipped = testcase.find("skipped")
            cases.append({
                "classname": testcase.get("classname", ""),
                "name": testcase.get("name", ""),
                "status": status,
                "skip_reason": (
                    skipped.get("message", "") if skipped is not None else ""
                ),
            })
        inputs.append({
            "path": str(path.relative_to(input_root or ROOT)),
            "sha256": sha256_file(path),
        })
    ET.ElementTree(root).write(
        output or MERGED_JUNIT, xml_declaration=True, encoding="unicode")
    read_junit_cases(output or MERGED_JUNIT, merged=True)
    return cases, inputs


def canonical_case_name(case):
    return "%s.%s" % (case["classname"], case["name"])


def firmware_version_tuple():
    raw = os.environ.get("FW_VERSION", "")
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", raw)
    if match is None:
        fail("FW_VERSION is missing or malformed: %r" % raw)
    return tuple(int(value) for value in match.groups())


# Every Features.Capability the firmware can report (device-protocol), as the
# names capability-gated python-keepkey tests skip with.
KNOWN_CAPABILITIES = frozenset((
    "certified-contacts-all-chains",
    "certified-contacts", "digidollar-address", "digidollar-transfer", "safe-native-review",
    "eip712-chunked-values", "entropy-audit-budget", "erc20-unlimited-approve-review",
    "erc20-unlimited-permit-review", "erc7730-runtime-review",
    "erc7730-typed-iteration", "erc7730-typed-settlement",
    "evm-certified-intent", "evm-max-amount-review", "evm-tx-metadata",
    "evm-signed-token-identity", "evm-unknown-token-review", "hive-release-review",
    "legacy-evm-router-signing", "maya-single-message", "monero-signing",
    "near-swap-matched", "near-swap-order", "osmosis-wire-guards",
    "permit2-review", "prompt-workflow-unwind", "protected-ping-presence",
    "ripple-memo-policy", "session-trust-lifetime", "solana-certified-review",
    "solana-lut-attestation", "solana-runtime-review", "solana-two-step-signing",
    "storage-v19-kdf",
    "tendermint-progress", "safe-reset-ceremony", "thor-deposit-review",
    "safe-typed-calls", "tron-trc20-review", "unverified-tx-confirm",
))


def release_missing_capabilities(cases):
    """Capabilities the firmware under test did not report.

    The firmware reports what it implements (Features.capabilities); a
    capability-gated python-keepkey test, including one census test per
    capability, skips with CAPABILITY_SKIP_PREFIX + name when the device does
    not report it. Nothing declared outside the firmware can add to this set.
    """
    missing_capabilities = {
        case["skip_reason"][len(CAPABILITY_SKIP_PREFIX):]
        for case in cases
        if case["status"] == "skip" and
        case["skip_reason"].startswith(CAPABILITY_SKIP_PREFIX)
    }
    unknown = sorted(missing_capabilities - KNOWN_CAPABILITIES)
    if unknown:
        fail("capability skips name unknown capabilities: %s" %
             ", ".join(repr(name) for name in unknown))
    return missing_capabilities


# What each release must report, per product. Defined here, reviewed with the
# release, and NOT read from the firmware: a build that drops a capability
# from its own list must not also drop it from what the release requires.
# The 7.15.0 baseline lacks later capabilities such as permit2-review, which
# the 7.17.0 contract below adds.
RELEASE_CAPABILITIES = {
    "7.15.0": {
        "bitcoin-only": frozenset((
            "entropy-audit-budget", "prompt-workflow-unwind",
            "protected-ping-presence", "safe-reset-ceremony",
            "session-trust-lifetime",
        )),
        "full": frozenset((
            "eip712-chunked-values", "entropy-audit-budget", "prompt-workflow-unwind",
            "protected-ping-presence", "safe-reset-ceremony",
            "session-trust-lifetime", "legacy-evm-router-signing",
            "thor-deposit-review", "evm-max-amount-review",
            "evm-unknown-token-review", "evm-tx-metadata",
            "erc20-unlimited-approve-review", "erc20-unlimited-permit-review",
            "erc7730-runtime-review", "osmosis-wire-guards",
            "ripple-memo-policy", "hive-release-review",
            "solana-runtime-review", "maya-single-message",
            "tendermint-progress", "tron-trc20-review",
            "solana-lut-attestation", "certified-contacts",
        )),
    },
}


# Fork RC and release share the product contract. The Bitcoin-only build
# keeps the 7.15 controls.
RELEASE_CAPABILITIES["7.17.0"] = {
    "bitcoin-only": RELEASE_CAPABILITIES["7.15.0"]["bitcoin-only"],
    "full": RELEASE_CAPABILITIES["7.15.0"]["full"] | {
        "evm-certified-intent", "permit2-review", "solana-certified-review",
        "erc7730-typed-iteration", "erc7730-typed-settlement",
        "monero-signing", "safe-typed-calls", "certified-contacts-all-chains",
        "unverified-tx-confirm", "evm-signed-token-identity",
        "solana-two-step-signing", "near-swap-order", "near-swap-matched",
        "digidollar-address", "digidollar-transfer", "safe-native-review",
    },
}


def release_capability_gaps(fw_version, product, missing):
    """Required capabilities whose controls were skipped. None when this
    version has no release list, which release.yml also refuses."""
    required = RELEASE_CAPABILITIES.get(fw_version, {}).get(product)
    if required is None:
        return None
    return sorted(required & missing)


CENSUS_TEST = "test_firmware_capabilities.TestFirmwareCapabilities.test_"
SUPPORTS_FLAG_SKIP = re.compile(r"Firmware does not report (supports_\w+)$")
# Device feature flags that belong to a capability. A test can pass the
# capability gate and still skip on the flag (requires_solana_lut_attestation),
# and that skip carries no capability prefix.
SUPPORTS_FLAG_CAPABILITY = {
    "supports_solana_lut_attestation": "solana-lut-attestation",
}


# Independent of the submitted JUnit. A passing capability census or a
# plausible skip reason cannot replace a required user-flow test.
# The floors also catch a test declaration format change or incomplete
# checkout. New declarations in these suites must pass automatically.
_DEVICE_SUITES = {
    "ctap2.cpp": {"CTAP2": 8},
    "ctap2_cbor.cpp": {"CTAP2CBOR": 6},
    "fsm.cpp": {"AutoLockProgress": 37, "PinFailureLimit": 9},
    "storage.cpp": {"Storage": 56},
    "u2f.cpp": {"U2F": 5, "U2FWait": 33},
}
_FULL_AUTO_LOCK = (
    "AbortedStreamProgressDoesNotDeferTheNextWorkflow",
    "CosmosContinuationDefersAndMalformedAckTerminates",
    "CosmosStartDefersButPollingDoesNot",
    "EthereumChunksRenewButFeaturePollingDoesNot",
    "MayachainContinuationDefersAndMalformedAckTerminates",
    "MayachainStartDefersButPollingDoesNot",
    "OsmosisContinuationDefersAndMalformedAckTerminates",
    "OsmosisStartDefersButPollingDoesNot",
    "ThorchainContinuationDefersAndMalformedAckTerminates",
    "ThorchainStartDefersButPollingDoesNot",
    "TypedDataProgressDefersButPollingEventuallyLocks",
    "UnregisteredTendermintCannotRenewTheDeadline",
)

_SHARED_DEVICE_MODULES = (
    "test_msg_setpinfailurelimit", "test_msg_features_pin_failures",
    "test_msg_wipecode_setup", "test_msg_changepin", "test_msg_wipedevice",
    "test_storage_version_gate", "test_msg_recoverydevice_cipher",
    "test_msg_recoverydevice_cipher_dryrun",
)


@lru_cache(maxsize=None)
def python_cases(module, directory=None):
    """Collect unittest methods from the pinned client without importing it."""
    path = (directory or REPORT_GENERATOR.parents[1] / "tests") / (module + ".py")
    cases = frozenset(
        f"{module}.{cls.name}.{method.name}"
        for cls in ast.parse(path.read_text()).body if isinstance(cls, ast.ClassDef)
        for method in cls.body
        if isinstance(method, ast.FunctionDef) and method.name.startswith("test_"))
    if not cases:
        fail("no test methods in " + module)
    return cases


@lru_cache(maxsize=None)
def device_controls(product, fw_version):
    if fw_version != "7.17.0":
        return frozenset()
    required = set()
    native = _DEVICE_SUITES.copy()
    if product == "full":
        # A suffix after the suite name limits collection to a method prefix.
        native["fsm.cpp"] = {**native["fsm.cpp"], "NearSwap": 7,
                             "ContactBookSigning.NearSwap": 34}
        # The TEX step-1 test also carries the signed-TEX order refusal.
        native["review_handlers.cpp"] = {
            "ReviewHandlers.ZcashNear": 2,
            "ReviewHandlers.ZcashTexStep1PaysTheOwnOneTimeAddress": 1}
        native["digidollar.cpp"] = {
            "DigiDollarAddress": 2, "DigiDollar": 8, "DigiDollarRecord": 2,
            "DigiDollarTransfer": 14, "DigiDollarDuplicate": 1}
    for source, suites in native.items():
        path = ROOT / "unittests" / "firmware" / source
        tests = re.findall(r"^TEST(?:_F)?\(\s*(\w+),\s*(\w+)\s*\)", path.read_text(), re.M)
        for suite, minimum in suites.items():
            classname, _, prefix = suite.partition(".")
            names = {cls + "." + method for cls, method in tests
                     if cls == classname and method.startswith(prefix)}
            if len(names) < minimum:
                fail("incomplete native control list for " + suite)
            required.update(names)
    for module in _SHARED_DEVICE_MODULES:
        required.update(python_cases(module))
    if product == "full":
        required.remove("Storage.BitcoinOnlyBandMigrates")
        required.update(python_cases("test_msg_ton_signtx"))
        required.update(python_cases("test_msg_near_swap"))
        refusal = ("test_msg_solana_two_step.TestSolanaTwoStep."
                   "test_near_sol_order_refuses_certified_review")
        if refusal not in python_cases("test_msg_solana_two_step"):
            fail("missing pinned control " + refusal)
        required.add(refusal)
        required.update(python_cases("test_msg_getaddress_digidollar"))
        required.update(python_cases("test_msg_signtx_digidollar"))
    elif product == "bitcoin-only":
        required.remove("Storage.BitcoinOnlyBandRefused")
        required.remove("U2FWait.SolanaRefreshKeepsTheDisplayUntilFinish")
        required.remove("U2FWait.TypedDataSignsTheSameAfterU2FIsAnsweredBusy")
        for method in _FULL_AUTO_LOCK:
            required.remove("AutoLockProgress." + method)
        required.update(python_cases("test_msg_bitcoin_only_variant"))
    else:
        fail("unknown product " + product)
    return frozenset(required)


def required_case_gaps(cases, required):
    """A pass and a duplicate, even with different prefixes, are ambiguous."""
    seen = {key: [] for key in required}
    for case in cases:
        # JUnit may prefix a module with its checkout path. Match a complete
        # native suite or Python module and class, never a method alone.
        parts = case["classname"].split(".")
        for cls in {parts[-1], ".".join(parts[-2:])}:
            key = cls + "." + case["name"]
            if key in seen:
                seen[key].append(case["status"])
    return ["%s: %s" % (key, statuses or "missing")
            for key, statuses in sorted(seen.items()) if statuses != ["pass"]]


def release_control_gaps(fw_version, product, cases):
    """Everything that keeps this product's required capabilities from
    counting as tested; None when the version has no release list.

    Absence of a capability skip is not evidence, so each required
    capability's census test must appear once and pass. A test that skipped on
    a device flag is a gap unless the flag belongs to a capability this
    product does not require; an unmapped flag is a gap (fail closed).
    """
    gaps = release_capability_gaps(
        fw_version, product, release_missing_capabilities(cases))
    if gaps is None:
        return None
    gaps.extend(required_case_gaps(cases, device_controls(product, fw_version)))
    required = RELEASE_CAPABILITIES[fw_version][product]
    for capability in sorted(required):
        census = CENSUS_TEST + capability.replace("-", "_")
        found = [case["status"] for case in cases
                 if canonical_case_name(case) == census or
                 canonical_case_name(case).endswith("." + census)]
        if found != ["pass"]:
            gaps.append("census %s: %s" % (capability, found or "missing"))
    for case in cases:
        match = SUPPORTS_FLAG_SKIP.match(case["skip_reason"])
        if case["status"] != "skip" or match is None:
            continue
        capability = SUPPORTS_FLAG_CAPABILITY.get(match.group(1))
        if capability is None or capability in required:
            gaps.append("%s skipped: %s" % (
                canonical_case_name(case), match.group(1)))
    return gaps


def bitcoin_only_control_gaps(cases):
    """Bitcoin-only failures and missing base or version-specific controls."""
    gaps = ["failed: " + canonical_case_name(case) for case in cases
            if case["status"] in ("fail", "error")]
    required = BITCOIN_ONLY_REQUIRED_CASES | device_controls(
        "bitcoin-only", os.environ.get("FW_VERSION"))
    gaps.extend(required_case_gaps(cases, required))
    return gaps


def validate_cases(cases):
    failures = [case for case in cases
                if case["status"] in ("fail", "error")]
    if failures:
        fail("authoritative JUnit has %d failure/error case(s)" % len(failures))
    missing_capabilities = release_missing_capabilities(cases)
    required_cases = BASE_REQUIRED_CASES | device_controls(
        "full", os.environ.get("FW_VERSION"))
    if "hive-release-review" not in missing_capabilities:
        required_cases.update(HIVE_REQUIRED_CASES)
    if "evm-max-amount-review" not in missing_capabilities:
        required_cases.update(EVM_REQUIRED_CASES)
    if "ripple-memo-policy" not in missing_capabilities:
        required_cases.update(RIPPLE_REQUIRED_CASES)
    if "osmosis-wire-guards" not in missing_capabilities:
        if firmware_version_tuple() >= (7, 15, 0):
            required_cases.update(OSMOSIS_REQUIRED_CASES)
        else:
            required_cases.update(OSMOSIS_LEGACY_REQUIRED_CASES)
    missing = required_case_gaps(cases, required_cases)
    if missing:
        fail("required release controls must pass exactly once: %s" %
             ", ".join(missing))


def read_junit_cases(path, merged=False):
    try:
        parsed = ET.parse(path)
    except ET.ParseError as exc:
        fail("malformed JUnit %s: %s" % (path, exc))
    cases = {}
    for testcase in parsed.getroot().iter("testcase"):
        name = "%s.%s" % (testcase.get("classname", ""),
                          testcase.get("name", ""))
        skipped = testcase.find("skipped")
        case = (case_status(testcase),
                skipped.get("message", "") if skipped is not None else "")
        # A second copy could mask a failing one; evidence must be unambiguous.
        # Only a merged census may repeat a name (the Zcash sources are built
        # into more than one native binary), and then with the same result.
        if name in cases and (not merged or cases[name][0] != case[0]):
            fail("duplicate JUnit testcase %s in %s" % (name, path))
        cases[name] = case
    return cases


def require_cosmos(path):
    cases = read_junit_cases(path)
    for name in ("btc_maya_only_memo_is_titled_mayachain", "btc_shared_chain_memo_keeps_thorchain_title",
                 "cosmos_send_swap_memo_is_parsed", "cosmos_send_maya_only_memo_is_titled_mayachain",
                 "cosmos_send_plain_memo_stays_raw", "cosmos_send_unparseable_swap_memo_stays_raw",
                 "cosmos_send_refused_swap_memo_signs_nothing"):
        if [v[0] for k, v in cases.items() if ("." + k).endswith(".test_cosmos_memos.TestCosmosMemos.test_" + name)] != ["pass"]:
            fail("Missing or unsuccessful Cosmos memo case " + name)
    return path


def isolated_review_cases():
    cases = set(python_cases("test_msg_ethereum_erc7730_safe_nested"))
    bridges = "test_msg_ethereum_erc7730_bridges"
    cases.update(python_cases(bridges))
    # Pytest also collects the Safe class imported by the bridges module.
    safe = "test_msg_ethereum_erc7730_safe"
    cases.update(bridges + name[len(safe):] for name in python_cases(safe)
                 if name.startswith(safe + ".TestBaseSafeIncident."))
    solana = "test_msg_solana_schema_v4"
    cases.update(python_cases(solana))
    # Solana installs its fixture tests at import time. Bind them to the
    # pinned screen expectations, independently of pytest discovery.
    path = REPORT_GENERATOR.parents[1] / "tests" / "solana_v4_expected.json"
    cases.update(solana + ".TestSolanaSchemaV4.test_" + key.replace("-", "_")
                 for key in json.loads(path.read_text()))
    return cases


def contracts(variant):
    yield from CONTRACT_JUNIT.items()
    if variant == "full":
        jupiter = python_cases("test_jupiter_rfq", ROOT / "scripts/emulator/solana")
        if len(jupiter) < 100:
            fail("incomplete Jupiter RFQ control list")
        for suite, cases in (
                ("jupiter-rfq", jupiter),
                ("safe-incident", python_cases("test_msg_ethereum_erc7730_safe")),
                ("native-contacts", python_cases("test_msg_native_certified_contacts") |
                 python_cases("test_msg_ethereum_certified_contacts")),
                ("isolated-reviews", isolated_review_cases())):
            yield f"junit-{suite}.xml", {variant: dict.fromkeys(sorted(cases), "pass")}


def validate_contract_junit(root, missing_capabilities=frozenset(),
                            btc_missing_capabilities=None):
    """Each product is judged by its own missing capabilities. Bitcoin-only
    uses missing_capabilities too when btc_missing_capabilities is None."""
    missing = {"full": missing_capabilities,
               "bitcoin-only": missing_capabilities
               if btc_missing_capabilities is None else btc_missing_capabilities}
    inputs = []
    for variant, directory in sorted(CONTRACT_JUNIT_DIRS.items()):
        inputs.extend(validate_product_contract_junit(
            root, directory, variant, missing[variant]))
    return inputs


def validate_product_contract_junit(root, directory, variant, missing_capabilities):
    """Require every dedicated contract JUnit with exact per-case statuses.

    A case in CONTRACT_CAPABILITY expected to pass may instead skip with its
    capability's skip reason, but only if the firmware did not report that
    capability (missing_capabilities, derived from the capability skips).
    """
    inputs = []
    for filename, by_variant in sorted(contracts(variant)):
        path = Path(root) / directory / filename
        if not path.is_file() or path.stat().st_size == 0:
            fail("required %s contract JUnit missing: %s" % (variant, path))
        cases = read_junit_cases(path)
        if not cases:
            fail("contract JUnit contains no test cases: %s" % path)
        broken = sorted(name for name, (status, reason) in cases.items()
                        if status in ("fail", "error"))
        if broken:
            fail("%s %s has failing case(s): %s" %
                 (variant, filename, ", ".join(broken)))
        wrong = []
        if filename not in CONTRACT_JUNIT and len(cases) != len(by_variant[variant]):
            wrong.append("unexpected number of isolated cases")
        for required, expected in sorted(by_variant[variant].items()):
            found = [result for name, result in cases.items()
                     if name == required or name.endswith("." + required)]
            expected_reason = CONTRACT_SKIP_REASONS[required] if expected == "skip" else ""
            capability = CONTRACT_CAPABILITY.get(required)
            if found != [(expected, expected_reason)] and not (
                    expected == "pass" and
                    capability in missing_capabilities and
                    len(found) == 1 and found[0] in (
                        ("skip", CAPABILITY_SKIP_PREFIX + capability),
                        ("skip", CONTRACT_SKIP_REASONS[required]
                         if required in _ADDITIVE else None))):
                wrong.append("%s (expected %s, found %s)" % (
                    required, expected + ":" + expected_reason, repr(found) if found else "missing"))
        if wrong:
            fail("%s %s contract cases wrong: %s" %
                 (variant, filename, "; ".join(wrong)))
        inputs.append({
            "variant": variant,
            "path": str(path.relative_to(root)),
            "sha256": sha256_file(path),
        })
    return inputs


def validate_native_contract_junit(root, missing_capabilities=frozenset()):
    """Bind owned native controls to each product's actual GoogleTest run.

    A NATIVE_CAPABILITY case may be absent (never failed) only if the firmware
    did not report its capability.
    """
    inputs = []
    for variant, relative in sorted(NATIVE_CONTRACT_JUNIT.items()):
        path = Path(root) / relative
        if not path.is_file() or path.stat().st_size == 0:
            fail("required %s native contract JUnit missing: %s" %
                 (variant, path))
        # Retain duplicate detection and reject errors before inspecting the
        # GoogleTest status attribute (disabled cases lack a failure node).
        cases = read_junit_cases(path)
        broken = sorted(name for name, (status, _) in cases.items()
                        if status in ("fail", "error"))
        if broken:
            fail("%s native contract JUnit has failing case(s): %s" %
                 (variant, ", ".join(broken)))
        statuses = {
            "%s.%s" % (case.get("classname", ""), case.get("name", "")):
            case.get("status", "")
            for case in ET.parse(path).getroot().iter("testcase")
        }
        wrong = sorted(
            name for name in BLOCK13_NATIVE_CASES[variant]
            if (cases.get(name) != ("pass", "") or statuses.get(name) != "run")
            and not (name not in cases and
                     NATIVE_CAPABILITY.get(name) in missing_capabilities))
        if wrong:
            fail("%s native contract cases missing or not passing/run: %s" %
                 (variant, ", ".join(wrong)))
        if variant == "bitcoin-only":
            unexpected = sorted(_BLOCK13_NATIVE_FULL_ONLY.intersection(cases))
            if unexpected:
                fail("bitcoin-only native evidence contains full-only cases: " +
                     ", ".join(unexpected))
        inputs.append({
            "variant": variant,
            "path": str(relative),
            "sha256": sha256_file(path),
        })
    return inputs


def validate_screenshots(screenshot_root):
    pngs = sorted(screenshot_root.rglob("*.png"))
    if not pngs:
        fail("no OLED PNGs were retained")
    sequences = []
    for manifest_path in sorted(screenshot_root.rglob("frames.json")):
        with open(manifest_path, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        directory = manifest_path.parent
        expected = manifest.get("frames", [])
        actual_pngs = sorted(directory.glob("btn*.png"))
        if manifest.get("frame_count") != len(expected):
            fail("frame_count mismatch: %s" % manifest_path)
        if [item.get("file") for item in expected] != [p.name for p in actual_pngs]:
            fail("frame list mismatch: %s" % manifest_path)
        for item, png in zip(expected, actual_pngs):
            if item.get("sha256") != sha256_file(png):
                fail("frame hash mismatch: %s" % png)
        sequences.append({
            "path": str(directory.relative_to(ROOT)),
            "manifest_sha256": sha256_file(manifest_path),
            "frame_count": len(actual_pngs),
        })
    if not sequences:
        fail("OLED frames have no completeness manifests")
    manifested = sum(item["frame_count"] for item in sequences)
    if manifested != len(pngs):
        fail("%d OLED PNGs exist but manifests account for %d" %
             (len(pngs), manifested))
    return pngs, sequences


def validate_arm_manifests(arm_dir, firmware_sha, python_sha):
    required = {"full", "bitcoin-only"}
    manifests = {}
    for manifest_path in sorted(arm_dir.glob("*/arm-build-manifest.json")):
        artifact = manifest_path.parent.name
        matches = [variant for variant in required
                   if artifact.endswith("-" + variant)]
        if len(matches) != 1:
            fail("unrecognized ARM artifact directory: %s" % artifact)
        variant = matches[0]
        if variant in manifests:
            fail("duplicate ARM manifest for %s" % variant)
        with open(manifest_path, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        if manifest.get("firmware_sha") != firmware_sha:
            fail("ARM manifest firmware SHA does not match checkout: %s" %
                 artifact)
        if manifest.get("python_sha") != python_sha:
            fail("ARM manifest Python SHA does not match gitlink: %s" %
                 artifact)
        if manifest.get("variant") != variant:
            fail("ARM manifest variant does not match artifact: %s" % artifact)
        files = manifest.get("files", [])
        if not files:
            fail("ARM manifest contains no binaries: %s" % artifact)
        for item in files:
            path = manifest_path.parent / item.get("name", "")
            if not path.is_file() or sha256_file(path) != item.get("sha256"):
                fail("ARM artifact hash mismatch: %s" % path)
        manifests[variant] = {
            "artifact": artifact,
            "manifest_path": manifest_path,
            "manifest": manifest,
            "manifest_sha256": sha256_file(manifest_path),
        }
    if set(manifests) != required:
        fail("expected full and bitcoin-only ARM manifests, found: %s" %
             ", ".join(sorted(manifests)))
    return manifests


def require_native_junit(root, product_dir=Path("test-reports"), variant="full"):
    """Merge only the native suites required for this product."""
    native_dir = Path(root) / product_dir / "firmware-unit"
    required = ("firmware.xml", "board.xml", "crypto.xml")
    if variant == "full":
        required += ("zcash-display.xml", "pallas-ct.xml", "zcash-crypto.xml")
    missing = [name for name in required
               if not (native_dir / name).is_file()
               or (native_dir / name).stat().st_size == 0]
    if missing:
        raise SystemExit("ERROR: required native JUnit inputs missing or empty: " +
                         ", ".join(missing))
    for name in required:
        try:
            statuses = [status for status, _ in read_junit_cases(native_dir / name).values()]
        except RuntimeError as exc:
            raise SystemExit("ERROR: malformed native JUnit %s: %s" % (name, exc))
        if "pass" not in statuses or "fail" in statuses or "error" in statuses:
            raise SystemExit("ERROR: invalid native JUnit results: " + name)
    return sorted(native_dir / name for name in required)


def prepare_monero_evidence(path, firmware_sha):
    """Validate, bind, and copy only explicitly verified public evidence files.

    Never copy an entire source directory: the nearby raw run can contain
    wallet fixtures and credentials that are intentionally not report inputs.
    """
    spec = importlib.util.spec_from_file_location(
        "monero_report_evidence", MONERO_REPORT_GENERATOR)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    bundle = helper.validate_evidence(path)
    if bundle["manifest"]["provenance"]["firmware_commit"] != firmware_sha:
        fail("Monero evidence does not match the checked-out firmware commit")
    for source, digest in bundle["manifest"]["provenance"]["source_sha256"].items():
        checked_out = ROOT / source
        if not checked_out.is_file() or sha256_file(checked_out) != digest:
            fail("Monero evidence source does not match the checked-out firmware source: " + source)
    destination = REPORT_DIR / ("monero-evidence-" + bundle["manifest_sha256"][:16])
    if destination.is_symlink():
        fail("Monero report destination must not be a symlink")
    destination.mkdir(parents=True, exist_ok=True)
    files = [bundle["manifest_path"]] + bundle["files"]
    for source in files:
        relative = source.relative_to(bundle["source_root"])
        target = destination / relative
        current = destination
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                fail("Monero report destination must not contain symlinks")
        target.parent.mkdir(parents=True, exist_ok=True)
        if source != target:
            shutil.copyfile(source, target)
    copied_manifest = destination / bundle["manifest_path"].name
    # Detect source mutation between initial validation and copying as well.
    copied = helper.validate_evidence(copied_manifest)
    if copied["manifest_sha256"] != bundle["manifest_sha256"]:
        fail("Monero evidence changed while being copied")
    return copied


def junit_summary(cases):
    counts = {status: sum(case["status"] == status for case in cases)
              for status in ("pass", "skip", "fail", "error")}
    counts["total"] = len(cases)
    return {"counts": counts,
            "skips": [case for case in cases if case["status"] == "skip"]}


def render_reports(pdf, arguments, monero=None):
    """Bind only the files produced by this invocation of the pinned renderer."""
    targets = {"pdf": pdf, "html": pdf.with_name("test-evidence.html")}
    for path in targets.values():
        for previous in (path, path.with_name(path.name + ".sha256")):
            if previous.is_file() or previous.is_symlink():
                previous.unlink()
    receipt = pdf.with_suffix(pdf.suffix + ".monero.json")
    if receipt.is_file() or receipt.is_symlink():
        receipt.unlink()
    render_command = [sys.executable, str(REPORT_GENERATOR)]
    if monero:
        render_command = [sys.executable, str(MONERO_REPORT_GENERATOR),
                          "--evidence", str(monero["manifest_path"]),
                          "--canonical-renderer", str(REPORT_GENERATOR), "--"]
    subprocess.run(render_command + ["--output=%s" % pdf] + arguments,
                   cwd=str(ROOT), check=True)
    artifacts = {}
    for kind, path in targets.items():
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            fail("missing or invalid rendered report: " + path.name)
        digest = sha256_file(path)
        artifacts[kind] = {"path": path.name, "sha256": digest}
        path.with_name(path.name + ".sha256").write_text(
            "%s  %s\n" % (digest, path.name), encoding="ascii")
    return artifacts


def main():
    if not REPORT_GENERATOR.is_file():
        fail("report generator submodule is not initialized")

    firmware_sha = git("rev-parse", "HEAD")
    python_sha = git("rev-parse", "HEAD:deps/python-keepkey")
    expected_firmware = os.environ.get("KK_FIRMWARE_SHA", firmware_sha)
    expected_python = os.environ.get("KK_PYTHON_SHA", python_sha)
    if expected_firmware != firmware_sha or expected_python != python_sha:
        fail("workflow metadata does not match checked-out source")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    monero_path = os.environ.get("KK_MONERO_EVIDENCE", "")
    monero = prepare_monero_evidence(monero_path, firmware_sha) if monero_path else None
    junit_paths = [ROOT / "test-reports" / "python-keepkey" / "junit.xml"]
    junit_paths.append(require_cosmos(junit_paths[0].with_name("junit-cosmos-memos.xml")))
    junit_paths += require_native_junit(ROOT)
    junit_paths.append(ROOT / "test-reports" / "dylib-junit.xml")
    junit_paths.append(ROOT / "test-reports" / "emulator" / "lifecycle.xml")
    missing_junit = [str(path) for path in junit_paths if not path.is_file()]
    if missing_junit:
        fail("required JUnit inputs missing: %s" % ", ".join(missing_junit))

    cases, junit_inputs = merge_junit(junit_paths)
    validate_cases(cases)
    # The capabilities the firmware did not report, from the JUnit skips.
    missing_capabilities = release_missing_capabilities(cases)
    # Bitcoin-only has its own Python results and the firmware, board and
    # crypto native suites. The three additional Zcash suites are full-only.
    # Keep the full product's merged JUnit intact for the PDF.
    btc_dir = Path("test-reports") / "bitcoin-only"
    btc_junit = ROOT / btc_dir / "python-keepkey" / "junit.xml"
    if not btc_junit.is_file():
        fail("bitcoin-only JUnit missing: %s" % btc_junit)
    btc_cases, btc_inputs = merge_junit(
        [btc_junit] + require_native_junit(ROOT, btc_dir, "bitcoin-only"), BTC_MERGED_JUNIT)
    btc_missing_capabilities = release_missing_capabilities(btc_cases)
    contract_inputs = validate_contract_junit(
        ROOT, missing_capabilities, btc_missing_capabilities)
    contract_inputs += validate_native_contract_junit(ROOT, missing_capabilities)

    screenshot_root = ROOT / "test-reports" / "screenshots"
    pngs, sequences = validate_screenshots(screenshot_root)

    arm_dir = ROOT / "test-reports" / "arm"
    arm_manifests = validate_arm_manifests(
        arm_dir, firmware_sha, python_sha)

    wrapper_hash = sha256_file(Path(__file__))
    renderer_hash = sha256_file(REPORT_GENERATOR)
    monero_hash = sha256_file(MONERO_REPORT_GENERATOR) if monero else ""
    generator_hash = hashlib.sha256(
        (wrapper_hash + renderer_hash + monero_hash).encode("ascii")).hexdigest()
    arm_manifest_hash = hashlib.sha256(json.dumps({
        variant: item["manifest_sha256"]
        for variant, item in sorted(arm_manifests.items())
    }, sort_keys=True).encode("ascii")).hexdigest()
    run_url = os.environ.get("KK_RUN_URL", "")
    fw_version = os.environ.get("FW_VERSION", "")
    if not fw_version:
        fail("FW_VERSION is required")

    btc_device_gaps = required_case_gaps(
        btc_cases, device_controls("bitcoin-only", fw_version))
    if btc_device_gaps:
        fail("bitcoin-only device controls must pass exactly once: %s" %
             ", ".join(btc_device_gaps))

    screenshot_junit = (
        ROOT / "test-reports" / "python-keepkey" /
        "junit-screenshots.xml")
    if not screenshot_junit.is_file():
        fail("screenshot-selection JUnit is missing")
    subprocess.run([
        sys.executable, str(REPORT_GENERATOR),
        "--screenshot-audit=%s" % screenshot_root,
        "--audit-junit=%s" % screenshot_junit,
        "--fw-version=%s" % fw_version,
    ], cwd=str(ROOT), check=True)

    subprocess.run([
        sys.executable, str(REPORT_GENERATOR),
        "--validate-junit",
        "--junit=%s" % MERGED_JUNIT,
        "--fw-version=%s" % fw_version,
    ], cwd=str(ROOT), check=True)

    rendered = render_reports(REPORT_PDF, [
        "--isolated-junit=%s" % screenshot_junit.with_name("junit-isolated-reviews.xml"),
        "--safe-junit=%s" % screenshot_junit.with_name("junit-safe-incident.xml"),
        "--junit=%s" % MERGED_JUNIT,
        "--screenshots=%s" % screenshot_root,
        "--fw-version=%s" % fw_version,
        "--firmware-sha=%s" % firmware_sha,
        "--python-sha=%s" % python_sha,
        "--run-url=%s" % run_url,
        "--generator-sha256=%s" % generator_hash,
        "--arm-manifest-sha256=%s" % arm_manifest_hash,
    ], monero=monero)

    generated_at = datetime.datetime.now(
        datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    evidence = {
        "schema": 1,
        "generated_at": generated_at,
        "firmware_sha": firmware_sha,
        "python_sha": python_sha,
        "firmware_pr": os.environ.get("KK_FIRMWARE_PR", ""),
        "python_pr": os.environ.get("KK_PYTHON_PR", ""),
        "run_url": run_url,
        "workflow_event": os.environ.get("KK_WORKFLOW_EVENT", ""),
        "generators": {
            "combined_sha256": generator_hash,
            "wrapper_sha256": wrapper_hash,
            "renderer_sha256": renderer_hash,
        },
        "junit": {
            **junit_summary(cases),
            "inputs": junit_inputs,
            "contract_inputs": contract_inputs,
            "merged_sha256": sha256_file(MERGED_JUNIT),
        },
        # Every capability whose controls skipped, required or not. Recorded
        # only: release.yml reads release_capability_gaps below instead.
        "missing_capabilities": sorted(missing_capabilities),
        "missing_capabilities_bitcoin_only": sorted(btc_missing_capabilities),
        # Required capabilities skipped (by prefix or by a device flag) or
        # whose census test did not pass, per product.
        "release_capability_gaps": {
            "full": release_control_gaps(fw_version, "full", cases),
            "bitcoin-only": release_control_gaps(
                fw_version, "bitcoin-only", btc_cases),
        },
        # Base controls per product; release.yml refuses any entry. The full
        # product's are enforced above (validate_cases), so it is empty here.
        "required_controls": {
            "full": [],
            "bitcoin-only": bitcoin_only_control_gaps(btc_cases),
        },
        "bitcoin_only_junit": {
            **junit_summary(btc_cases),
            "inputs": btc_inputs,
            "merged_sha256": sha256_file(BTC_MERGED_JUNIT),
        },
        "oled": {
            "frame_count": len(pngs),
            "selection_junit_sha256": sha256_file(screenshot_junit),
            "frames": [{
                "path": str(path.relative_to(ROOT)),
                "sha256": sha256_file(path),
            } for path in pngs],
            "sequences": sequences,
        },
        "arm": {
            "manifest_set_sha256": arm_manifest_hash,
            "variants": {
                variant: {
                    "artifact": item["artifact"],
                    "manifest_sha256": item["manifest_sha256"],
                    "files": item["manifest"]["files"],
                }
                for variant, item in sorted(arm_manifests.items())
            },
        },
        **rendered,
    }
    if monero:
        receipt = REPORT_PDF.with_suffix(REPORT_PDF.suffix + ".monero.json")
        if receipt.is_symlink() or not receipt.is_file():
            fail("Monero PDF appendix receipt was not created")
        receipt_content = json.loads(receipt.read_text())
        if (receipt_content.get("evidence_manifest_sha256") != monero["manifest_sha256"] or
                receipt_content.get("monero_report_generator_sha256") != monero_hash or
                receipt_content.get("renderer_sha256") != renderer_hash or
                receipt_content.get("pdf_sha256") != evidence["pdf"]["sha256"] or
                not isinstance(receipt_content.get("monero_pages"), int) or
                receipt_content["monero_pages"] < 1):
            fail("Monero PDF appendix receipt does not bind the current report inputs")
        evidence["generators"]["monero_report_sha256"] = monero_hash
        evidence["monero"] = {
            "evidence_manifest": str(monero["manifest_path"].relative_to(REPORT_DIR)),
            "evidence_manifest_sha256": monero["manifest_sha256"],
            "firmware_commit": firmware_sha,
            "scope": monero["manifest"]["scope"],
            "transaction_count": len(monero["manifest"]["transactions"]),
            "screen_count": len(monero["screens"]),
            "pdf_receipt_sha256": sha256_file(receipt),
        }
    manifest_path = REPORT_DIR / "test-report-manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(evidence, handle, sort_keys=True, indent=2)
        handle.write("\n")

    print("presign evidence: %d tests, %d OLED frames, PDF %s" %
          (len(cases), len(pngs), evidence["pdf"]["sha256"]))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        sys.exit(1)
