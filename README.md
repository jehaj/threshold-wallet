# A Threshold Wallet from BeDOZ

Educational two-party threshold signing protocols for a cryptocurrency wallet, built with arithmetic BeDOZa MPC in the trusted-dealer model.

A signing key kept in one place is a single point of failure, and every
extra copy is another target. In a threshold wallet, several parties share
the key and jointly produce an ordinary signature without ever
reconstructing the actual key.

The project covers two signature schemes:

- **Schnorr**: the parties jointly create the nonce point R and the
  signature response without revealing the key x or the nonce k. The core
  technique is lifting shares of a scalar a to the public group element aG
  (see Dalskov et al., threshold DNSSEC).
- **ECDSA**: the parties jointly compute the signature (r, s) without
  revealing the key or nonce.

The goal is signatures that libsecp256k1's standard verifier accepts.

> ⚠️ Educational only. Security is passive (honest-but-curious parties) with
> trusted preprocessing. Do not use this for real funds.

## Layout

Four protocol implementations live under `src/`:

- `simple_schnorr` — 2-party Schnorr in a toy group.
- `schnorr` — 2-party BIP-340 Schnorr on secp256k1.
- `ecdsa` — 2-party ECDSA on secp256k1.
- `active_schnorr` — Schnorr with active (malicious) security via verifiable secret sharing.

Each module follows the same pattern: `protocol.rs` holds the public
parameters, the challenge hash, and `sign` (which sets up the parties and
runs them on separate threads); `party.rs` holds one party's state and its
local computations; `tests.rs` covers the protocol end to end.

## Run

```sh
cargo run
```

## Test

```sh
cargo test
```

Note the `simple_schnorr` tests use a toy group of order q = 17, so they
can fail with probability 1/17. Just rerun if that happens.
