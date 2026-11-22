# Elements+ node

This branch contains upstream Elements, native BIP300/BIP301 deposits,
withdrawals and BMM bidding, and Utreexo accumulator development tooling.
Confidential transaction range proofs, surjection proofs and amount validation
remain native Elements features.

No exchange, USDD bridge, SP1 jet, proof program or external verifier archive is
part of this branch. The fairmint exchange is maintained on `fairmint-exchange`.
The previous complete implementation is preserved on
`archive/exchange-usdd-sp1-20261027`.

## Production Identity

The v2 Elements chain uses ECX mainnet as its parent. Its data subdirectory is
`elements-native-mainnet-v2-elementsplus`, with P2P port 7082 and RPC port 7081. Start v2
with fresh chain data and keep wallets associated with their original network.
The frozen identity is in `src/elements_drivechain_identity.h`; its independent
serializer is `contrib/devtools/elements_identity_refreeze.py`.

The genesis and pegged asset commit to ECX mainnet, slot 24 and the child
consensus rules. Parent replay tracks the elected Elements+ declaration.
A recognized successor can take over after a successful ECX replacement vote
while the genesis, asset and earlier eligible deposits retain their identities.

## Build and Test

Use the platform instructions in `doc/build-unix.md` or `doc/build-osx.md` and the
[Haskell compiler and test setup](src/haskell/README.md#compiler-and-test-setup).
Use **GHC 9.6.7** and **cabal-install >= 3.14.2.0**. CMake builds the Haskell
library and native node together. No USDD or SP1 verifier archive is required.

```sh
cmake -S . -B build -DBUILD_TESTS=ON \
  -DELEMENTS_GHC="$(command -v ghc-9.6.7)"
cmake --build build -j1
ctest --test-dir build --output-on-failure
```

Keep RPC private and authenticated. Configure a synced parent matching the frozen
network identity, using a local cookie or the authenticated TLS transport
described in `doc/drivechain-rpc-security.md`. Start with
`drivechainl1blocksync=0`; enabling a producer and funding its dedicated bidding
wallet are separate operator decisions.

## Documentation

- [Production network identity](doc/drivechain-network-identity.md)
- [Utreexo development tooling](doc/utreexo-test-chain.md)
- [Deposits and withdrawals](doc/drivechain-peg-operations.md)
- [RPC reference](doc/supported-rpcs.md)
- [Security reporting](SECURITY.md)
- [MIT license](COPYING)
