use std::sync::mpsc;
use std::thread;

use num_bigint::BigUint;

use super::party::{Opening, Party};
use super::protocol::{sign, sha256_hash, ProtocolParams};
use super::trusted_dealer::TrustedDealer;
use super::verify::verify;

#[test]
fn sign_then_verify() {
    // Given a Toy Schnorr group: q = 17 divides p - 1 = 102, and g = 2^6 mod 103 has order q.
    let p = ProtocolParams::new(
        BigUint::from(103u32),
        BigUint::from(17u32),
        BigUint::from(64u32),
        sha256_hash,
    );
    // When I ask for a signature on m
    let m = BigUint::from(42u32);
    let (sig, pk) = sign(p.clone(), m.clone());
    // Then it should be valid
    assert!(verify(pk, p, sig.clone(), m.clone()), "{sig:?} is not a valid signature on {m}");
}

#[test]
fn sign_then_verify_another() {
    // Given a Toy Schnorr group: q = 17 divides p - 1 = 102, and g = 2^6 mod 103 has order q.
    let p = ProtocolParams::new(
        BigUint::from(103u32),
        BigUint::from(17u32),
        BigUint::from(64u32),
        sha256_hash,
    );
    let m = BigUint::from(42u32);
    let m_prime = BigUint::from(43u32);

    let (sig, pk) = sign(p.clone(), m);

    // then it fails on another message
    assert!(!verify(pk, p, sig, m_prime));
}

#[test]
fn sign_then_verify_modified_signature() {
    // Given a Toy Schnorr group: q = 17 divides p - 1 = 102, and g = 2^6 mod 103 has order q.
    let p = ProtocolParams::new(
        BigUint::from(103u32),
        BigUint::from(17u32),
        BigUint::from(64u32),
        sha256_hash,
    );
    let m = BigUint::from(42u32);
    let (sig, pk) = sign(p.clone(), m.clone());

    // when the z component is modified
    let (e, z) = sig;
    let sig_prime = (e.clone(), z + 1u32);

    // then it fails
    assert!(!verify(pk, p, sig_prime, m));
}

#[test]
fn sign_then_verify_wrong_public_key() {
    // Given a Toy Schnorr group: q = 17 divides p - 1 = 102, and g = 2^6 mod 103 has order q.
    let p = ProtocolParams::new(
        BigUint::from(103u32),
        BigUint::from(17u32),
        BigUint::from(64u32),
        sha256_hash,
    );
    let m = BigUint::from(42u32);
    let (sig, _pk1) = sign(p.clone(), m.clone());
    let (_sig2, pk2) = sign(p.clone(), m.clone());

    // then it fails
    assert!(!verify(pk2, p, sig, m));
}

#[test]
fn multiple_signs_are_different() {
    // Given a Toy Schnorr group: q = 17 divides p - 1 = 102, and g = 2^6 mod 103 has order q.
    let p = ProtocolParams::new(
        BigUint::from(103u32),
        BigUint::from(17u32),
        BigUint::from(64u32),
        sha256_hash,
    );
    let m = BigUint::from(42u32);
    let (sig1, _pk1) = sign(p.clone(), m.clone());
    let (sig2, _pk2) = sign(p, m);

    assert_ne!(sig1, sig2);
}

#[test]
#[should_panic]
fn mismatched_messages_between_parties() {
    // q = 4294962299 divides p - 1 = 8589924598, and g = 4 has order q mod p.
    let p = ProtocolParams::new(
        BigUint::from(8589924599u64),
        BigUint::from(4294962299u32),
        BigUint::from(4u32),
        sha256_hash,
    );

    let (from_p2, to_p1) = mpsc::channel();
    let (from_p1, to_p2) = mpsc::channel();
    let p1 = Party::new(p.clone(), to_p1, from_p1);
    let p2 = Party::new(p.clone(), to_p2, from_p2);

    let td = TrustedDealer::new(p.clone());
    let (x_share_a, x_share_b) = td.rand();
    let (k_share_a, k_share_b) = td.rand();

    let (m1, m2) = (BigUint::from(42u32), BigUint::from(43u32));
    let ((_sig1, _pk1), (_sig2, _pk2)) = thread::scope(|s| {
        let (m1_for_p1, m2_for_p2) = (m1.clone(), m2.clone());
        let h1 = s.spawn(move || p1.run(m1_for_p1, k_share_a, x_share_a));
        let h2 = s.spawn(move || p2.run(m2_for_p2, k_share_b, x_share_b));
        (h1.join().unwrap(), h2.join().unwrap())
    });

    // Panics above: the parties hash different messages, so their shares of z
    // no longer match the tags and the MAC check in open_scalar aborts.
}

#[test]
fn panics_when_sending_wrong_shares() {
    // q = 4294962299 divides p - 1 = 8589924598, and g = 4 has order q mod p.
    let p = ProtocolParams::new(
        BigUint::from(8589924599u64),
        BigUint::from(4294962299u32),
        BigUint::from(4u32),
        sha256_hash,
    );

    let (from_p2, to_p1) = mpsc::channel();
    let (from_p1, to_p2) = mpsc::channel();
    let p1 = Party::new(p.clone(), to_p1, from_p1);
    // we act as p2

    let td = TrustedDealer::new(p.clone());
    let (x_share_a, _x_share_b) = td.rand();
    let (k_share_a, _k_share_b) = td.rand();

    let m1 = BigUint::from(42u32);
    let h1 = thread::spawn(move || p1.run(m1, k_share_a, x_share_a));

    // do the protocol, but send wrong share.

    // Malicious p2: reply to every opening with a corrupted share, keeping
    // the tag unchanged so p1's MAC check must fail.
    while let Ok(opening) = to_p2.recv() {
        let _ = from_p2.send(Opening::new(opening.share + 1u32, opening.tag));
    }

    // p1 must abort instead of completing the signature.
    assert!(
        h1.join().is_err(),
        "p1 completed a signature despite receiving corrupted openings"
    );
}