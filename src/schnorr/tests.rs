use std::sync::mpsc;
use std::thread;

use num_bigint::BigUint;
use secp256k1::schnorr::Signature;
use super::party::Party;
use super::protocol::{sign, challenge_hash, Msg, ProtocolParams};

fn protocol_params() -> ProtocolParams {
    ProtocolParams::new(
        // p: field size
        BigUint::parse_bytes(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16).unwrap(),
        // n: curve order
        BigUint::parse_bytes(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16).unwrap(),
        challenge_hash,
    )
}

#[test]
fn sign_then_verify() {
    let p = protocol_params();
    // When I ask for a signature on m
    let m = "HELLO WORLD";
    let (sig, pk) = sign(p.clone(), m);
    // Then it should be valid
    sig.verify(m.as_bytes(), &pk).expect("Verify failed");

}


#[test]
fn sign_then_verify_another() {
    // given signatures on m and m'
    let p = protocol_params();
    let m = "HELLO WORLD";
    let m_prime = "GOODBYE WORLD";

    let (sig, pk) = sign(p.clone(), m);

    // then it fails
    assert!(sig.verify(m_prime.as_bytes(), &pk).is_err())
}

#[test]
fn sign_then_verify_modified_signature() {
    // given signatures on m
    let p = protocol_params();
    let m = "HELLO WORLD";

    let (sig, pk) = sign(p.clone(), m);

    // when the signature s is modified to s' by changing the last byte
    let mut b = sig.to_byte_array();
    b[63] ^= 1;
    let sig1 = Signature::from_byte_array(b);

    // then it fails
    assert!(sig1.verify(m.as_bytes(), &pk).is_err())
}

#[test]
fn sign_then_verify_wrong_public_key() {
    let p = protocol_params();
    let m = "HELLO WORLD";
    let (sig, _pk1) = sign(p.clone(), m);
    let (_sig2, pk2) = sign(p, m);

    // then it fails
    assert!(sig.verify(m.as_bytes(), &pk2).is_err())
}

#[test]
fn multiple_signs_are_different() {
    let p = protocol_params();
    let m = "HELLO WORLD";
    let (sig1, _pk1) = sign(p.clone(), m);
    let (sig2, _pk2) = sign(p, m);

    let r1 = &sig1.serialize()[..32];
    let r2 = &sig2.serialize()[..32];
    assert_ne!(r1, r2);
    assert_ne!(sig1, sig2);
}

#[test]
fn rushing_adversary_forces_zero_secret_key() {
    let p = protocol_params();
    let (from_p2, to_p1) = mpsc::channel();
    let (from_p1, to_p2) = mpsc::channel();
    let p1 = Party::new(p, to_p1, from_p1);
    // we act as p2

    let h1 = thread::spawn(move || p1.run(b"HELLO WORLD"));

    // Rushing adversary: wait for p1's key share, then negate it, so the
    // shared key is the identity (sk = 0) and combine fails.
    if let Ok(Msg::PkShare(share)) = to_p2.recv() {
        let _ = from_p2.send(Msg::PkShare(share.negate()));
    }

    assert!(
        h1.join().is_err(),
        "p1 completed a signature although the shared key is the identity"
    );
}

#[test]
fn rushing_adversary_forces_identity_nonce() {
    let p = protocol_params();
    let (from_p2, to_p1) = mpsc::channel();
    let (from_p1, to_p2) = mpsc::channel();
    let p1 = Party::new(p, to_p1, from_p1);
    // we act as p2

    let h1 = thread::spawn(move || p1.run(b"HELLO WORLD"));

    // Answer the key round honestly by forwarding p1's own share.
    if let Ok(Msg::PkShare(share)) = to_p2.recv() {
        let _ = from_p2.send(Msg::PkShare(share));
    }

    // Rushing adversary: wait for p1's nonce share, then negate it, so the
    // combined nonce is the point at infinity and combine fails.
    if let Ok(Msg::NonceShare(nonce)) = to_p2.recv() {
        let _ = from_p2.send(Msg::NonceShare(nonce.negate()));
    }

    assert!(
        h1.join().is_err(),
        "p1 completed a signature although the combined nonce is the identity"
    );
}

#[test]
#[should_panic]
fn mismatched_messages_between_parties() {
    let p = protocol_params();
    
    let (from_p2, to_p1) = mpsc::channel();
    let (from_p1, to_p2) = mpsc::channel();
    let p1 = Party::new(p.clone(), to_p1, from_p1);
    let p2 = Party::new(p, to_p2, from_p2);

    thread::scope(|s| {
        s.spawn(move || p1.run(b"hello"));
        s.spawn(move || p2.run(b"world"));
    });
}
