use crate::adminfile::{KdfCost, admin_key_is_encrypted, decode_admin_key, encode_admin_key};
use crate::audit::{AuditError, entry_hash, verify_chain};
use crate::envelope::{
    SealParams, check_not_expired, open_into, open_to_vec, seal, sign_envelope, sign_revoke,
    verify_envelope, verify_revoke,
};
use crate::keys::{AdminSigner, HostKeyPair, Recipient, derive_secret_id, host_id_from_label};
use crate::provider::{FileKeyProvider, KeyProvider};
use bv_proto::canonical::{from_cbor, to_cbor};
use bv_proto::{AuditEntry, Envelope, Error, RevokeRequest};
use ed25519_dalek::VerifyingKey;

const SID: [u8; 32] = [0x11; 32];

fn host(name: &str) -> HostKeyPair {
    HostKeyPair::generate(host_id_from_label(name)).unwrap()
}

fn recips(hosts: &[&HostKeyPair]) -> Vec<Recipient> {
    hosts.iter().map(|h| h.recipient()).collect()
}

fn seal_for(admin: &AdminSigner, hosts: &[&HostKeyPair], pt: &[u8], version: u64) -> Envelope {
    let r = recips(hosts);
    seal(
        &SealParams {
            secret_id: SID,
            version,
            epoch: 1,
            created_at: 1_700_000_000,
            expires_at: 0,
            recipients: &r,
            plaintext: pt,
        },
        admin,
    )
    .unwrap()
}

fn pinned(a: &AdminSigner) -> Vec<VerifyingKey> {
    vec![a.verifying_key()]
}

// ---------------------------------------------------------------- round trips

#[test]
fn roundtrip_all_boundary_sizes() {
    let admin = AdminSigner::generate().unwrap();
    let h = host("a");
    for n in [0usize, 1, 17, 4092, 4093, 16380, 16381, 65532] {
        let pt: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let env = seal_for(&admin, &[&h], &pt, 1);
        let want_bucket = match n {
            0..=4092 => 4096,
            4093..=16380 => 16384,
            _ => 65536,
        };
        assert_eq!(env.header.bucket_size, want_bucket, "len {n}");
        assert_eq!(env.ciphertext.len(), want_bucket as usize + 16);
        let v = verify_envelope(&env, &pinned(&admin)).unwrap();
        assert_eq!(&**open_to_vec(v, &h).unwrap(), pt.as_slice(), "len {n}");
    }
}

#[test]
fn oversized_payload_rejected() {
    let admin = AdminSigner::generate().unwrap();
    let h = host("a");
    let r = recips(&[&h]);
    let err = seal(
        &SealParams {
            secret_id: SID,
            version: 1,
            epoch: 1,
            created_at: 0,
            expires_at: 0,
            recipients: &r,
            plaintext: &vec![0u8; 65533],
        },
        &admin,
    )
    .unwrap_err();
    assert!(matches!(err, Error::PayloadTooLarge));
}

#[test]
fn multiple_recipients_each_can_open() {
    let admin = AdminSigner::generate().unwrap();
    let (a, b, c) = (host("a"), host("b"), host("c"));
    let env = seal_for(&admin, &[&a, &b, &c], b"shared", 1);
    let v = verify_envelope(&env, &pinned(&admin)).unwrap();
    for h in [&a, &b, &c] {
        assert_eq!(&**open_to_vec(v, h).unwrap(), b"shared");
    }
}

// ------------------------------------------------------------- wrong keys

#[test]
fn non_recipient_and_wrong_private_key_fail() {
    let admin = AdminSigner::generate().unwrap();
    let (a, outsider) = (host("a"), host("outsider"));
    let env = seal_for(&admin, &[&a], b"top secret", 1);
    let v = verify_envelope(&env, &pinned(&admin)).unwrap();

    // Not in the recipient list at all.
    assert!(matches!(
        open_to_vec(v, &outsider),
        Err(Error::NotRecipient)
    ));

    // Claims host a's id but holds different private keys.
    let impostor = HostKeyPair::generate(a.host_id()).unwrap();
    assert!(matches!(
        open_to_vec(v, &impostor),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn failed_open_zeroizes_output_buffer() {
    let admin = AdminSigner::generate().unwrap();
    let a = host("a");
    let mut env = seal_for(&admin, &[&a], b"x", 1);
    env.ciphertext[10] ^= 1;
    sign_envelope(&mut env, &admin).unwrap(); // valid signature over bad ciphertext
    let v = verify_envelope(&env, &pinned(&admin)).unwrap();
    let mut out = vec![0xFFu8; 4096];
    assert!(open_into(v, &a, &mut out).is_err());
    assert!(
        out.iter().all(|&b| b == 0),
        "plaintext residue left in buffer"
    );
    // Too-small buffer is an error, not a panic.
    let mut small = vec![0u8; 100];
    assert!(open_into(v, &a, &mut small).is_err());
}

// ---------------------------------------------------------------- tampering

/// Every single-byte modification of the serialized envelope must be rejected at
/// decode, signature verification, or decryption. Exhaustive over all bytes.
#[test]
fn any_single_byte_flip_is_rejected() {
    let admin = AdminSigner::generate().unwrap();
    let a = host("a");
    let env = seal_for(&admin, &[&a], b"tamper me", 1);
    let wire = to_cbor(&env).unwrap();
    let pin = pinned(&admin);

    // Guard against a vacuous test: the untampered wire MUST decode, verify and open.
    let ok: Envelope = from_cbor(&wire).expect("untampered envelope must decode");
    assert_eq!(ok, env);
    let v = verify_envelope(&ok, &pin).expect("untampered envelope must verify");
    assert_eq!(&**open_to_vec(v, &a).unwrap(), b"tamper me");

    let (mut at_decode, mut at_verify, mut at_open) = (0usize, 0usize, 0usize);
    for i in 0..wire.len() {
        let mut bad = wire.clone();
        bad[i] ^= 0x01;
        match from_cbor::<Envelope>(&bad) {
            Err(_) => at_decode += 1,
            Ok(e) => match verify_envelope(&e, &pin) {
                Err(_) => at_verify += 1,
                Ok(v) => {
                    assert!(open_to_vec(v, &a).is_err(), "flip at byte {i} was accepted");
                    at_open += 1;
                }
            },
        }
    }
    assert_eq!(at_decode + at_verify + at_open, wire.len());
    // Most flips land in signed data and must be caught by the signature, not just by
    // the decoder; if this fails, the test is no longer exercising crypto verification.
    assert!(
        at_verify > wire.len() / 2,
        "decode={at_decode} verify={at_verify} open={at_open}"
    );
}

/// Tamper *then re-sign with the real admin key*, so the signature is valid and the
/// AEAD layer alone must catch it: header (AAD), slot fields, nonce, ciphertext, pad.
#[test]
fn aead_layer_catches_tampering_even_when_resigned() {
    let admin = AdminSigner::generate().unwrap();
    let a = host("a");
    let good = seal_for(&admin, &[&a], b"secret value", 1);

    type Mutator = Box<dyn Fn(&mut Envelope)>;
    let cases: Vec<(&str, Mutator)> = vec![
        (
            "header.created_at (AAD only)",
            Box::new(|e| e.header.created_at += 1),
        ),
        ("header.expires_at", Box::new(|e| e.header.expires_at = 5)),
        (
            "header.version (AAD + KEK info)",
            Box::new(|e| e.header.version += 1),
        ),
        (
            "header.epoch (AAD + KEK info)",
            Box::new(|e| e.header.epoch += 1),
        ),
        (
            "header.secret_id (AAD + KEK info)",
            Box::new(|e| e.header.secret_id[0] ^= 1),
        ),
        (
            "slot.eph_x25519_pub",
            Box::new(|e| e.recipient_slots[0].eph_x25519_pub[3] ^= 1),
        ),
        (
            "slot.kem_ct",
            Box::new(|e| e.recipient_slots[0].kem_ct[100] ^= 1),
        ),
        (
            "slot.wrap_nonce",
            Box::new(|e| e.recipient_slots[0].wrap_nonce[0] ^= 1),
        ),
        (
            "slot.wrapped_dek",
            Box::new(|e| e.recipient_slots[0].wrapped_dek[5] ^= 1),
        ),
        (
            "slot.wrapped_dek tag",
            Box::new(|e| e.recipient_slots[0].wrapped_dek[47] ^= 1),
        ),
        ("payload_nonce", Box::new(|e| e.payload_nonce[23] ^= 1)),
        ("ciphertext first byte", Box::new(|e| e.ciphertext[0] ^= 1)),
        (
            "ciphertext trailing pad byte",
            Box::new(|e| e.ciphertext[4095] ^= 1),
        ),
        ("ciphertext tag", Box::new(|e| e.ciphertext[4096 + 15] ^= 1)),
    ];
    for (name, mutate) in cases {
        let mut bad = good.clone();
        mutate(&mut bad);
        sign_envelope(&mut bad, &admin).unwrap();
        let v = verify_envelope(&bad, &pinned(&admin)).unwrap_or_else(|e| {
            panic!("{name}: re-signed envelope should verify structurally: {e}")
        });
        assert!(
            open_to_vec(v, &a).is_err(),
            "{name}: AEAD accepted tampering"
        );
    }
}

#[test]
fn invalid_signature_and_signers_rejected() {
    let admin = AdminSigner::generate().unwrap();
    let other = AdminSigner::generate().unwrap();
    let a = host("a");
    let env = seal_for(&admin, &[&a], b"v", 1);

    // Flipped signature byte.
    let mut bad = env.clone();
    bad.admin_sig[0] ^= 1;
    assert!(matches!(
        verify_envelope(&bad, &pinned(&admin)),
        Err(Error::BadSignature)
    ));
    // Signed by an admin that is not pinned.
    assert!(matches!(
        verify_envelope(&env, &pinned(&other)),
        Err(Error::UnknownSigner)
    ));
    // Forged: attacker claims admin's fingerprint but signs with their own key.
    let mut forged = env.clone();
    forged.admin_sig = other.sign(b"anything");
    assert!(matches!(
        verify_envelope(&forged, &pinned(&admin)),
        Err(Error::BadSignature)
    ));
    // No pinned keys at all.
    assert!(verify_envelope(&env, &[]).is_err());
}

#[test]
fn unsorted_or_malformed_slots_rejected_even_if_signed() {
    let admin = AdminSigner::generate().unwrap();
    let (a, b) = (host("a"), host("b"));
    let mut env = seal_for(&admin, &[&a, &b], b"v", 1);
    env.recipient_slots.swap(0, 1);
    assert!(verify_envelope(&env, &pinned(&admin)).is_err());

    let mut dup = seal_for(&admin, &[&a, &b], b"v", 1);
    dup.recipient_slots[1] = dup.recipient_slots[0].clone();
    assert!(verify_envelope(&dup, &pinned(&admin)).is_err());

    let mut short = seal_for(&admin, &[&a], b"v", 1);
    short.recipient_slots[0].kem_ct.pop();
    assert!(verify_envelope(&short, &pinned(&admin)).is_err());

    let mut none = seal_for(&admin, &[&a], b"v", 1);
    none.recipient_slots.clear();
    assert!(verify_envelope(&none, &pinned(&admin)).is_err());
}

#[test]
fn slot_ordering_is_deterministic_and_canonical() {
    let admin = AdminSigner::generate().unwrap();
    let hosts = [host("zeta"), host("alpha"), host("mid")];
    let forward: Vec<&HostKeyPair> = hosts.iter().collect();
    let reverse: Vec<&HostKeyPair> = hosts.iter().rev().collect();
    let e1 = seal_for(&admin, &forward, b"v", 1);
    let e2 = seal_for(&admin, &reverse, b"v", 1);
    let ids = |e: &Envelope| {
        e.recipient_slots
            .iter()
            .map(|s| s.host_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&e1), ids(&e2));
    assert!(ids(&e1).windows(2).all(|w| w[0] < w[1]));
    // The canonical encoding of the slot list is a pure function of the slot contents.
    let enc = to_cbor(&e1.recipient_slots).unwrap();
    assert_eq!(enc, to_cbor(&e1.recipient_slots.clone()).unwrap());
    // Wire round trip preserves order and bytes exactly.
    let wire = to_cbor(&e1).unwrap();
    assert_eq!(
        to_cbor(&from_cbor::<Envelope>(&wire).unwrap()).unwrap(),
        wire
    );
}

#[test]
fn duplicate_or_missing_recipients_rejected_at_seal() {
    let admin = AdminSigner::generate().unwrap();
    let a = host("a");
    let r = vec![a.recipient(), a.recipient()];
    let p = |recipients: &[Recipient]| {
        seal(
            &SealParams {
                secret_id: SID,
                version: 1,
                epoch: 1,
                created_at: 0,
                expires_at: 0,
                recipients,
                plaintext: b"x",
            },
            &admin,
        )
    };
    assert!(p(&r).is_err());
    assert!(p(&[]).is_err());
}

#[test]
fn expiry_check() {
    let admin = AdminSigner::generate().unwrap();
    let a = host("a");
    let mut env = seal_for(&admin, &[&a], b"v", 1);
    assert!(
        check_not_expired(&env.header, u64::MAX).is_ok(),
        "0 = no expiry"
    );
    env.header.expires_at = 100;
    assert!(check_not_expired(&env.header, 99).is_ok());
    assert!(matches!(
        check_not_expired(&env.header, 100),
        Err(Error::Expired)
    ));
}

// ------------------------------------------------------ keys, files, ids

#[test]
fn host_private_bundle_roundtrip_and_file_provider() {
    use std::os::unix::fs::PermissionsExt;
    let admin = AdminSigner::generate().unwrap();
    let a = host("a");
    let env = seal_for(&admin, &[&a], b"via file", 1);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host.key");
    std::fs::write(&path, &**a.to_private_bytes().unwrap()).unwrap();

    // World/group readable: refused.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        FileKeyProvider::new(&path).load_host_keys(),
        Err(Error::InsecurePermissions(_))
    ));
    // 0600 and 0400: accepted, and the loaded keys really decrypt.
    for mode in [0o600, 0o400] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let loaded = FileKeyProvider::new(&path).load_host_keys().unwrap();
        assert_eq!(loaded.recipient(), a.recipient());
        let v = verify_envelope(&env, &pinned(&admin)).unwrap();
        assert_eq!(&**open_to_vec(v, &loaded).unwrap(), b"via file");
    }
}

#[test]
fn recipient_validation_rejects_bad_keys() {
    let a = host("a");
    let mut r = a.recipient();
    assert!(r.validate().is_ok());
    r.mlkem768_pub.pop();
    assert!(r.validate().is_err());
    let mut low_order = a.recipient();
    low_order.x25519_pub = [0; 32]; // low-order point: ECDH output is all zeros
    let admin = AdminSigner::generate().unwrap();
    let err = seal(
        &SealParams {
            secret_id: SID,
            version: 1,
            epoch: 1,
            created_at: 0,
            expires_at: 0,
            recipients: &[low_order],
            plaintext: b"x",
        },
        &admin,
    );
    assert!(err.is_err(), "low-order X25519 key must be refused");
}

#[test]
fn admin_key_file_plain_and_passphrase() {
    let admin = AdminSigner::generate().unwrap();
    let cheap = KdfCost {
        m_kib: 8,
        t_cost: 1,
        parallelism: 1,
    };

    let plain = encode_admin_key(&admin, None, cheap).unwrap();
    assert!(!admin_key_is_encrypted(&plain).unwrap());
    assert_eq!(
        decode_admin_key(&plain, None).unwrap().fingerprint(),
        admin.fingerprint()
    );

    let enc = encode_admin_key(&admin, Some(b"correct horse"), cheap).unwrap();
    assert!(admin_key_is_encrypted(&enc).unwrap());
    // The seed must not appear in the file.
    assert!(!enc.windows(32).any(|w| w == &admin.seed()[..]));
    assert_eq!(
        decode_admin_key(&enc, Some(b"correct horse"))
            .unwrap()
            .fingerprint(),
        admin.fingerprint()
    );
    assert!(decode_admin_key(&enc, Some(b"wrong")).is_err());
    assert!(decode_admin_key(&enc, None).is_err());
    // Tampered file never decodes.
    let mut bad = enc.to_vec();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(decode_admin_key(&bad, Some(b"correct horse")).is_err());
}

#[test]
fn ids_are_deterministic_and_unambiguous() {
    assert_eq!(
        derive_secret_id("db", b"salt"),
        derive_secret_id("db", b"salt")
    );
    assert_ne!(
        derive_secret_id("db", b"salt"),
        derive_secret_id("db", b"salt2")
    );
    // (name, salt) boundary cannot be shifted.
    assert_ne!(derive_secret_id("ab", b"c"), derive_secret_id("a", b"bc"));
    assert_ne!(host_id_from_label("a"), host_id_from_label("b"));
}

#[test]
fn revoke_request_signature() {
    let admin = AdminSigner::generate().unwrap();
    let other = AdminSigner::generate().unwrap();
    let req = RevokeRequest {
        cert_serial: Some("abcd".into()),
        host_id: None,
        reason: "stolen".into(),
        timestamp: 1,
        signer: admin.fingerprint(),
    };
    let signed = sign_revoke(req, &admin).unwrap();
    assert!(verify_revoke(&signed, &pinned(&admin)).is_ok());
    assert!(matches!(
        verify_revoke(&signed, &pinned(&other)),
        Err(Error::UnknownSigner)
    ));
    let mut tampered = signed.clone();
    tampered.request.reason = "different".into();
    assert!(matches!(
        verify_revoke(&tampered, &pinned(&admin)),
        Err(Error::BadSignature)
    ));
}

// --------------------------------------------------------------- audit chain

fn chain(n: u64) -> Vec<AuditEntry> {
    let mut out = Vec::new();
    let mut prev = [0u8; 32];
    for id in 1..=n {
        let (actor, action, target, status) =
            (format!("actor{id}"), "GET_SECRET", format!("t{id}"), "OK");
        let h = entry_hash(&prev, 1000 + id, &actor, action, &target, status);
        out.push(AuditEntry {
            id,
            prev_hash: prev,
            entry_hash: h,
            timestamp: 1000 + id,
            actor,
            action: action.into(),
            target_id: target,
            status: status.into(),
        });
        prev = h;
    }
    out
}

#[test]
fn audit_chain_verifies_and_reports_head() {
    let c = chain(6);
    let (head, last) = verify_chain(&c, 1, [0; 32]).unwrap();
    assert_eq!(last, 6);
    assert_eq!(head, c[5].entry_hash);
    // Resuming from a checkpoint works too.
    let (head2, last2) = verify_chain(&c[3..], 4, c[2].entry_hash).unwrap();
    assert_eq!((head2, last2), (head, 6));
    // Empty continuation returns the checkpoint unchanged.
    assert_eq!(verify_chain(&[], 7, head).unwrap(), (head, 6));
}

#[test]
fn audit_chain_catches_modified_row() {
    for field in 0..4 {
        let mut c = chain(5);
        match field {
            0 => c[2].actor.push('x'),
            1 => c[2].action = "PUT_SECRET".into(),
            2 => c[2].target_id.push('x'),
            _ => c[2].status = "DENIED".into(),
        }
        assert_eq!(
            verify_chain(&c, 1, [0; 32]),
            Err(AuditError::HashMismatch { id: 3 })
        );
    }
    let mut c = chain(5);
    c[2].timestamp += 1;
    assert_eq!(
        verify_chain(&c, 1, [0; 32]),
        Err(AuditError::HashMismatch { id: 3 })
    );
}

#[test]
fn audit_chain_catches_modified_row_with_recomputed_hash() {
    // Attacker edits row 3 and fixes its own hash; row 4's prev_hash now disagrees.
    let mut c = chain(5);
    c[2].status = "DENIED".into();
    c[2].entry_hash = entry_hash(
        &c[2].prev_hash,
        c[2].timestamp,
        &c[2].actor,
        &c[2].action,
        &c[2].target_id,
        &c[2].status,
    );
    assert_eq!(
        verify_chain(&c, 1, [0; 32]),
        Err(AuditError::PrevMismatch { id: 4 })
    );
}

#[test]
fn audit_chain_catches_deleted_and_reordered_rows() {
    let mut deleted = chain(5);
    deleted.remove(2);
    assert_eq!(
        verify_chain(&deleted, 1, [0; 32]),
        Err(AuditError::Gap {
            expected: 3,
            found: 4
        })
    );
    let mut reordered = chain(5);
    reordered.swap(1, 2);
    assert_eq!(
        verify_chain(&reordered, 1, [0; 32]),
        Err(AuditError::Gap {
            expected: 2,
            found: 3
        })
    );
    // Dropping the first row is caught against the genesis expectation.
    let mut head_cut = chain(3);
    head_cut.remove(0);
    assert!(verify_chain(&head_cut, 1, [0; 32]).is_err());
}

#[test]
fn audit_field_boundaries_are_unambiguous() {
    let p = [0u8; 32];
    assert_ne!(
        entry_hash(&p, 1, "ab", "c", "t", "OK"),
        entry_hash(&p, 1, "a", "bc", "t", "OK")
    );
}
