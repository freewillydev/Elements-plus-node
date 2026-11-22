// Copyright (c) 2026 The Elements developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_ELEMENTS_DRIVECHAIN_IDENTITY_H
#define BITCOIN_ELEMENTS_DRIVECHAIN_IDENTITY_H

#ifdef ELEMENTS_DRIVECHAIN_IDENTITY_SELECTED
#error "Multiple frozen Elements network identities included in one translation unit"
#endif
#define ELEMENTS_DRIVECHAIN_IDENTITY_SELECTED

#include <array>
#include <cstdint>
#include <limits>
#include <haskell/resource_constants.h>

/**
 * Production identity of the sole built-in Elements Drivechain mainnet network.
 *
 * These values and the generated resource table have no runtime dependencies, so
 * startup gates, chain parameters, and wire codecs cannot silently drift.
 * The protocol manifest commits to the enforcer revision and parent rules.
 * Changing those commitments changes the child genesis and pegged asset.
 */
namespace ElementsDrivechainIdentity {

inline constexpr char NETWORK_ID[]{"elements"};
inline constexpr uint8_t SIDECHAIN_SLOT{24};

inline constexpr char P2P_MAGIC_DOMAIN[]{"ecash-elements-mainnet-native-slot24-elementsplus-p2p-v2"};
inline constexpr std::array<uint8_t, 4> P2P_MESSAGE_START{{0xec, 0xa, 0x74, 0x8}};
inline constexpr uint16_t P2P_PORT{7082};
inline constexpr uint16_t RPC_PORT{7081};
inline constexpr uint16_t MAINCHAIN_RPC_PORT{28532};
inline constexpr uint16_t ONION_TARGET_PORT{37082};
inline constexpr char DATA_DIR[]{"elements-native-mainnet-v2-elementsplus"};

// Canonical child coinbase commitment: OP_RETURN || PUSHBYTES_37 ||
// "ELMTP" || parent_hash_internal_bytes.
inline constexpr std::array<uint8_t, 5> PARENT_COMMITMENT_TAG{{'E', 'L', 'M', 'T', 'P'}};

inline constexpr uint8_t PUBKEY_ADDRESS_PREFIX{68};
inline constexpr uint8_t SCRIPT_ADDRESS_PREFIX{13};
inline constexpr uint8_t BLINDED_ADDRESS_PREFIX{6};
inline constexpr uint8_t PARENT_PUBKEY_ADDRESS_PREFIX{0};
inline constexpr uint8_t PARENT_SCRIPT_ADDRESS_PREFIX{5};

// First byte(s) of SHA256 over the documented ASCII derivation domains.
inline constexpr char WIF_PREFIX_DOMAIN[]{"ecash-elements-drivechain-wif-v1"};
inline constexpr uint8_t SECRET_KEY_PREFIX{0x37};
inline constexpr char EXT_PUBLIC_KEY_PREFIX_DOMAIN[]{"ecash-elements-drivechain-extpub-v1"};
inline constexpr std::array<uint8_t, 4> EXT_PUBLIC_KEY_PREFIX{{0x18, 0x71, 0x7d, 0xf5}};
inline constexpr char EXT_SECRET_KEY_PREFIX_DOMAIN[]{"ecash-elements-drivechain-extprv-v1"};
inline constexpr std::array<uint8_t, 4> EXT_SECRET_KEY_PREFIX{{0xb2, 0x63, 0xbd, 0x77}};

inline constexpr char BECH32_HRP[]{"elements"};
inline constexpr char BLECH32_HRP[]{"elementsl"};
inline constexpr char PARENT_BECH32_HRP[]{"bc"};
inline constexpr char PARENT_BLECH32_HRP[]{"bc"};

inline constexpr char PARENT_GENESIS[]{
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"};
inline constexpr char PARENT_POW_LIMIT[]{
    "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
inline constexpr char PARENT_SIGNET_CHALLENGE[]{
    ""};
// ECX mainnet launched with LayerTwo-Labs/bip300301_enforcer v1.0.1.
inline constexpr char BIP300301_ENFORCER_REVISION[]{
    "9c82499f91a010e22e3f31755b3799d7da246895"};
// Parent compatibility rules mirrored in the accompanying enforcer:
// sequential authenticated M6/CTIP transitions and bundle reproposal.
// BIP300301_LOCAL_RULE_ID is raw SHA256 of this exact ASCII domain (no NUL).
inline constexpr char BIP300301_LOCAL_RULE_DOMAIN[]{
    "ELEMENTS_SLOT24_SEQUENTIAL_M6_REPROPOSAL_V1"};
inline constexpr char BIP300301_LOCAL_RULE_ID[]{"e3aef07fcbf7c2a8e1b51d1deba7d552df546079f4b4e49b966dd9b5d059fb39"};
inline constexpr uint32_t PEGIN_MIN_DEPTH{6};

inline constexpr char GENESIS_STYLE[]{"elements"};
inline constexpr uint8_t SIGNBLOCK_CHALLENGE_OPCODE{0x51}; // OP_TRUE
inline constexpr uint32_t MAX_BLOCK_SIGNATURE_SIZE{1};
inline constexpr uint32_t GENESIS_TIME{1784334600};
inline constexpr uint32_t GENESIS_NONCE{0};
inline constexpr uint32_t GENESIS_BITS{0x207fffff};
inline constexpr int32_t GENESIS_VERSION{1};

inline constexpr int TAPROOT_DEPLOYMENT_BIT{2};
inline constexpr int SIMPLICITY_DEPLOYMENT_BIT{21};
inline constexpr int64_t DEPLOYMENT_ALWAYS_ACTIVE{-1};
inline constexpr int64_t DEPLOYMENT_NO_TIMEOUT{std::numeric_limits<int64_t>::max()};
inline constexpr int DEPLOYMENT_MIN_ACTIVATION_HEIGHT{0};

inline constexpr char HISTORICAL_PROPOSAL_DESCRIPTION_HEX[]{""};
inline constexpr char HISTORICAL_PROPOSAL_HASH[]{
    "0000000000000000000000000000000000000000000000000000000000000000"};
inline constexpr uint32_t HISTORICAL_PROPOSAL_HEIGHT{0};
inline constexpr char HISTORICAL_PROPOSAL_BLOCK_HASH[]{
    "0000000000000000000000000000000000000000000000000000000000000000"};
inline constexpr uint32_t HISTORICAL_ACTIVATION_HEIGHT{0};
inline constexpr char HISTORICAL_ACTIVATION_BLOCK_HASH[]{
    "0000000000000000000000000000000000000000000000000000000000000000"};

inline constexpr uint32_t PARENT_CHECKPOINT_HEIGHT{973727};
inline constexpr char PARENT_CHECKPOINT_HASH[]{"0000000000000000000132b722697381ee70f3c565ed8c2168ef68d54e3b4f04"};
inline constexpr char PARENT_CHECKPOINT_CHAINWORK[]{"000000000000000000000000000000000000000153ffcf078069d421d26612a0"};
inline constexpr char PARENT_CHECKPOINT_CTIP_TXID[]{
    "0000000000000000000000000000000000000000000000000000000000000000"};
inline constexpr uint32_t PARENT_CHECKPOINT_CTIP_VOUT{4294967295};
inline constexpr int64_t PARENT_CHECKPOINT_CTIP_VALUE{0};
// SHA256 of the canonical authenticated parent replay bootstrap state. Zero
// means the legacy genesis-derived bootstrap. A nonzero value is inseparable
// from the child identity and replay-store identity.
inline constexpr char PARENT_CHECKPOINT_BOOTSTRAP_STATE_COMMITMENT[]{"e7eb7da45f93aa19dc5fa0713bb40209dc73e25d1fa98ab530fdd93bb6472a94"};

inline constexpr uint16_t UNUSED_PROPOSAL_MAX_AGE{2016};
inline constexpr uint16_t UNUSED_ACTIVATION_THRESHOLD{1815};
inline constexpr uint16_t USED_PROPOSAL_MAX_AGE{12096};
inline constexpr uint16_t USED_ACTIVATION_THRESHOLD{6048};
inline constexpr uint16_t WITHDRAWAL_BUNDLE_MAX_AGE{12096};
inline constexpr uint16_t WITHDRAWAL_BUNDLE_INCLUSION_THRESHOLD{6048};
inline constexpr uint32_t PARENT_REPLAY_VERSION{6};
inline constexpr uint32_t ANNEX_FEATURE_VERSION{2};
inline constexpr uint16_t CURRENT_BMM_PARENT_MTP_JET_CATALOGUE_ITEM{51};
inline constexpr std::array<uint8_t, 3> CURRENT_BMM_PARENT_MTP_JET_ENCODING{{
    0x7c, 0x38, 0xcc,
}};
inline constexpr std::array<uint8_t, 32> CURRENT_BMM_PARENT_MTP_JET_CMR{{
    0x12, 0xdc, 0x3d, 0x4f, 0x22, 0x46, 0x68, 0x73,
    0xda, 0xaf, 0x83, 0xb1, 0x0e, 0x1c, 0xfa, 0x1e,
    0xa5, 0x51, 0xe2, 0x3a, 0xe7, 0xd0, 0xfb, 0xd6,
    0xd9, 0xda, 0x64, 0xce, 0x7e, 0x89, 0xa3, 0xe2,
}};
inline constexpr uint64_t CURRENT_BMM_PARENT_MTP_JET_COST_MWU{108};

// Filled from the reproducible CElementsDrivechainParams construction. These
// strings are compared by the release-mode startup identity gate.
inline constexpr char PROTOCOL_MANIFEST_HASH[]{"4d27bc36c0ee6b42c5ae60127afc998ed880e4c0c02d7b8c2ab16730c170ae63"};
// The published Elements+ v0 M1 for ECX slot 24. Parent replay authenticates its M2.
inline constexpr char PROPOSAL_DESCRIPTION_HEX[]{"0009456c656d656e74732b456c656d656e74732b206f6e2070726f64756374696f6e204543583a20636f6e666964656e7469616c207472616e73616374696f6e7320616e64206173736574732077697468204249503330302f424950333031206465706f736974732c207769746864726177616c7320616e64206d6572676564206d696e696e672e4dde32beadd057c8c0b004392278dcf289f44b2d43f27d205c5de16651c14189670b7b8a50d8129c37fbbd556ae022967131abd7"};
inline constexpr char PROPOSAL_HASH[]{"cf249fa80988e337733bbe46f72b0f3a6da8e6d8af3560f93df1bba2cb08f2ae"};
// Ordered, explicitly recognized M2 replacements of this same child. Each
// entry still needs its own successful ECX election before it can take effect.
inline constexpr std::array<const char*, 0> PROPOSAL_SUCCESSORS{};
inline constexpr char IDENTITY_COMMITMENT[]{"13e64e926862ab13bf74140e2652bf0b1b5e37305ca560e61c8f65c845be761b"};
inline constexpr char GENESIS_HASH[]{"339338fc0b0bb0335be328093701858361cfdaad31928825727113f402cc6f68"};
inline constexpr char GENESIS_MERKLE_ROOT[]{"df3b36a60b96492be97c55e3055ab594c781b3537d1f64d3e11490af6b0b0c8c"};
inline constexpr char PEGGED_ASSET[]{"15c55e428c298fb593589e4b3e020870913d247f419143d0fc916fffcf0860c1"};

} // namespace ElementsDrivechainIdentity

#endif // BITCOIN_ELEMENTS_DRIVECHAIN_IDENTITY_H
