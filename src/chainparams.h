// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINPARAMS_H
#define BITCOIN_CHAINPARAMS_H

#include <kernel/chainparams.h> // IWYU pragma: export

#include <memory>
#include <haskell/resource_constants.h>

class ArgsManager;
class CBaseChainParams;

/**
 * Creates and returns a std::unique_ptr<CChainParams> of the chosen chain.
 */
std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const ChainType chain);

/**
 * Release-mode startup gate for the sole built-in Elements Drivechain.
 * Returns false if any consensus, wire, address, or base-network identity
 * field differs from the frozen identity bundle.
 */
bool IsCanonicalElementsProductionIdentity(const CChainParams& params,
                                           const CBaseChainParams& base_params,
                                           std::string* error = nullptr);

/** Post-genesis Alpha-only consensus upgrade; never part of the historical M1/genesis commitment. */
inline constexpr int ALPHA_PEGIN_ONE_CONFIRMATION_HEIGHT{ElementsDrivechainIdentity::ALPHA_PEGIN_ONE_CONFIRMATION_HEIGHT};
bool HasAlphaPeginOneConfirmationUpgrade(const CChainParams& params);
/** child_height is the validated block-index height (active tip + 1 for admission).
 * A negative height uses the configured depth. Only the historical Alpha chain
 * has a height-dependent confirmation rule.
 */
uint32_t GetDrivechainPeginConfirmationDepth(const CChainParams& params, int child_height = -1);
/** Copied process-local facts for Haskell confirmation policy; not a chain encoding. */
std::vector<unsigned char> PeginConfirmationSnapshot(const CChainParams& params, int child_height);

/**
 * Return the currently selected parameters. This won't change after app
 * startup, except for unit tests.
 */
const CChainParams &Params();

/**
 * Sets the params returned by Params() to those for the given chain type.
 */
void SelectParams(const ChainType chain);

// ELEMENTS
std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const ChainTypeMeta chain);
void SelectParams(const ChainTypeMeta chain);

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const std::string& chain);
void SelectParams(const std::string& chain);

#endif // BITCOIN_CHAINPARAMS_H
