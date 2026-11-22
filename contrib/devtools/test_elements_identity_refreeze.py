#!/usr/bin/env python3
"""Independent serialization and isolation checks for the fresh child chain."""

import re
import tempfile
import unittest
from pathlib import Path

from elements_identity_refreeze import (
    Header, IDENTITY_HEADER, assert_current, mainnet_bootstrap_commitment,
    calculate_fresh, hash256, indexer_bindings,
)


def replace_field(header, name, value):
    pattern = rf"(inline constexpr [^;{{}}]+\s+{re.escape(name)}(?:\[\])?\s*\{{)[^{{}};]*(\}};)"
    encoded = f'"{value}"' if isinstance(value, str) else str(value).lower()
    header.text, count = re.subn(pattern, lambda m: m[1] + encoded + m[2], header.text, count=1)
    if count != 1:
        raise AssertionError(f"fixture field not found: {name}")


class GeneratedResourceHeaderTests(unittest.TestCase):
    def test_bootstrap_requires_explicit_directory(self):
        with self.assertRaisesRegex(ValueError, "explicit generated include directory"):
            Header(IDENTITY_HEADER.with_name("elements_drivechain_bootstrap.h"))

    def test_missing_generated_bootstrap_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError):
                Header(IDENTITY_HEADER.with_name("elements_drivechain_bootstrap.h"), Path(directory))

    def test_resources_and_missing_include(self):
        header = Header(IDENTITY_HEADER)
        self.assertEqual(header.integer("CONSENSUS_MAX_BLOCK_WEIGHT"), 4_000_000)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.h"
            path.write_text("#include <haskell/resource_constants.h>\n", encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                Header(path)


class FreshIdentityTests(unittest.TestCase):
    def setUp(self):
        self.header = Header(IDENTITY_HEADER)

    def test_frozen_identity_and_distinct_namespace(self):
        result = calculate_fresh(self.header)
        self.assertEqual(result, calculate_fresh(Header(IDENTITY_HEADER)))
        assert_current(self.header, result)
        self.assertEqual(result.genesis_hash, "339338fc0b0bb0335be328093701858361cfdaad31928825727113f402cc6f68")
        self.assertEqual(result.proposal_hash, "cf249fa80988e337733bbe46f72b0f3a6da8e6d8af3560f93df1bba2cb08f2ae")
        self.assertEqual(result.pegged_asset, "15c55e428c298fb593589e4b3e020870913d247f419143d0fc916fffcf0860c1")
        self.assertEqual(result.data_dir, "elements-native-mainnet-v2-elementsplus")
        self.assertEqual(result.p2p_message_start, "ec0a7408")
        self.assertEqual(result.p2p_message_start, hash256(result.p2p_magic_domain.encode())[:4].hex())
        self.assertTrue(result.parent_activation_required)
        self.assertFalse(result.future_parent_milestones_committed)
        published = (
            bytes([0, 9]) + b"Elements+" +
            b"Elements+ on production ECX: confidential transactions and assets "
            b"with BIP300/BIP301 deposits, withdrawals and merged mining." +
            bytes.fromhex("4dde32beadd057c8c0b004392278dcf289f44b2d43f27d205c5de16651c14189") +
            bytes.fromhex("670b7b8a50d8129c37fbbd556ae022967131abd7")
        )
        self.assertEqual(bytes.fromhex(result.proposal_description_hex), published)

    def test_occupied_slot_reports_effective_mainnet_votes_and_max_age(self):
        result = calculate_fresh(self.header)
        assert_current(self.header, result)
        self.assertEqual(result.used_slot_m2_votes_required, 6049)
        self.assertEqual(result.used_slot_proposal_max_age, 12096)
        self.assertEqual(self.header.integer("USED_ACTIVATION_THRESHOLD") + 1,
                         result.used_slot_m2_votes_required)
        self.assertEqual(self.header.integer("USED_PROPOSAL_MAX_AGE"),
                         result.used_slot_proposal_max_age)

    def test_mainnet_candidate_rejects_wrong_peg_depth_and_replay_terms(self):
        for name, value in (
            ("PEGIN_MIN_DEPTH", 100),
            ("UNUSED_PROPOSAL_MAX_AGE", 2017), ("UNUSED_ACTIVATION_THRESHOLD", 1008),
            ("USED_PROPOSAL_MAX_AGE", 26300), ("USED_ACTIVATION_THRESHOLD", 13150),
            ("WITHDRAWAL_BUNDLE_MAX_AGE", 26300), ("WITHDRAWAL_BUNDLE_INCLUSION_THRESHOLD", 13150),
        ):
            with self.subTest(name=name):
                header = Header(IDENTITY_HEADER)
                replace_field(header, name, value)
                with self.assertRaisesRegex(ValueError, name):
                    calculate_fresh(header)

    def test_retired_namespaces_and_enforcer_rejected(self):
        for name, value in (
            ("DATA_DIR", "elements-native-mainnet-v1"),
            ("DATA_DIR", "elements-native-mainnet-v2"),
            ("P2P_MAGIC_DOMAIN", "ecash-elements-mainnet-native-slot24-p2p-v2"),
            ("P2P_MAGIC_DOMAIN", "ecash-elements-mainnet-native-slot24-p2p-v1"),
            ("BIP300301_ENFORCER_REVISION", "0e27251ef351a522c72ab9ef079f75e06075390f"),
        ):
            with self.subTest(name=name):
                header = Header(IDENTITY_HEADER)
                replace_field(header, name, value)
                with self.assertRaises(ValueError):
                    calculate_fresh(header)

    def test_noncanonical_parent_state_rejected(self):
        for name, value in (
            ("HISTORICAL_PROPOSAL_DESCRIPTION_HEX", "00"),
            ("HISTORICAL_PROPOSAL_HASH", "11" * 32),
            ("HISTORICAL_ACTIVATION_HEIGHT", 1),
            ("PARENT_CHECKPOINT_HEIGHT", 967679),
            ("PARENT_CHECKPOINT_CHAINWORK", "00" * 32),
            ("PARENT_CHECKPOINT_CTIP_TXID", "11" * 32),
            ("PARENT_CHECKPOINT_CTIP_VOUT", 0),
            ("PARENT_CHECKPOINT_CTIP_VALUE", 1),
            ("PARENT_CHECKPOINT_BOOTSTRAP_STATE_COMMITMENT", "00" * 32),
        ):
            with self.subTest(name=name):
                header = Header(IDENTITY_HEADER)
                replace_field(header, name, value)
                with self.assertRaises(ValueError):
                    calculate_fresh(header)

    def test_unfrozen_rules_cannot_export_bindings(self):
        for name, value in (
            ("MAINCHAIN_RPC_PORT", 18302), ("PEGIN_MIN_DEPTH", 1),
            ("SIDECHAIN_SLOT", 130), ("PARENT_REPLAY_VERSION", 4),
            ("BIP300301_ENFORCER_REVISION", "00" * 20),
            ("PUBKEY_ADDRESS_PREFIX", 1), ("BECH32_HRP", "wrong"),
            ("GENESIS_HASH", "00" * 32), ("PEGGED_ASSET", "00" * 32),
            ("IDENTITY_COMMITMENT", "00" * 32),
        ):
            with self.subTest(name=name):
                header = Header(IDENTITY_HEADER)
                replace_field(header, name, value)
                with self.assertRaises(ValueError):
                    indexer_bindings(header)

    def test_recomputed_bootstrap_cannot_authorize_another_checkpoint(self):
        replace_field(self.header, "PARENT_CHECKPOINT_HASH", "44" * 32)
        with self.assertRaisesRegex(ValueError, "bootstrap commitment mismatch"):
            calculate_fresh(self.header)
        replace_field(self.header, "PARENT_CHECKPOINT_BOOTSTRAP_STATE_COMMITMENT",
                      mainnet_bootstrap_commitment(self.header))
        with self.assertRaisesRegex(ValueError, "canonical pre-activation checkpoint"):
            calculate_fresh(self.header)

    def test_namespace_rebinds_child_identity_independently_of_parent_declaration(self):
        original = calculate_fresh(self.header)
        replace_field(self.header, "RPC_PORT", 7071)
        changed = calculate_fresh(self.header)
        for field in ("genesis_hash", "pegged_asset", "protocol_manifest_hash", "identity_commitment"):
            self.assertNotEqual(getattr(original, field), getattr(changed, field))
        with self.assertRaises(ValueError):
            assert_current(self.header, changed)

    def test_changing_declaration_preserves_child_genesis_and_asset(self):
        original = calculate_fresh(self.header)
        replacement = bytes.fromhex(original.proposal_description_hex)[:-20] + bytes.fromhex("ab" * 20)
        replace_field(self.header, "PROPOSAL_DESCRIPTION_HEX", replacement.hex())
        replace_field(self.header, "PROPOSAL_HASH", hash256(replacement)[::-1].hex())
        changed = calculate_fresh(self.header)
        assert_current(self.header, changed)
        self.assertNotEqual(original.proposal_hash, changed.proposal_hash)
        for field in ("genesis_hash", "genesis_merkle_root", "pegged_asset",
                      "protocol_manifest_hash", "identity_commitment", "p2p_message_start"):
            self.assertEqual(getattr(original, field), getattr(changed, field))

    def test_indexer_bindings(self):
        bindings = indexer_bindings(self.header)
        self.assertEqual(bindings["network"], "native-fresh")
        self.assertEqual(bindings["sidechain_slot"], 24)
        self.assertEqual(bindings["rpc_port"], 7081)
        self.assertEqual(bindings["p2p_port"], 7082)
        self.assertEqual(bindings["p2p_magic_u32_le"].to_bytes(4, "little").hex(), "ec0a7408")
        self.assertEqual(bindings["native_asset"], self.header.string("PEGGED_ASSET"))
        self.assertEqual(bindings["bech32_hrp"], self.header.string("BECH32_HRP"))
        self.assertEqual(bindings["blech32_hrp"], self.header.string("BLECH32_HRP"))


if __name__ == "__main__":
    unittest.main()
