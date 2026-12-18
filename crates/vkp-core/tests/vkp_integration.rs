use proptest::prelude::*;
use vkp_core::*;

#[test]
fn full_identity_lifecycle_unencrypted_and_encrypted() {
    let rgba = synthetic_test_rgba(7);
    let png = encode_canonical_png(&rgba).unwrap();

    // 1. Unencrypted identity
    let params = KeygenParams::new(
        "Alice VKP <alice@example.com>",
        VkpSeed([0x11u8; 32]),
        1_735_000_000,
    );
    let id = generate_identity_from_png(&png, params).unwrap();

    // Tier 1 verification (cert + PNG)
    let r1 = verify_certificate(id.public_cert_armored.as_bytes(), Some(&png)).unwrap();
    assert!(r1.valid);
    assert_eq!(r1.tier, VerificationTier::Tier1FullPng);
    assert!(r1.png_verified);
    assert!(r1.derivation_verified);
    assert!(r1.cert_signatures_verified);
    assert_eq!(r1.user_id.as_deref(), Some("Alice VKP <alice@example.com>"));

    // Tier 2 verification (cert only)
    let r2 = verify_certificate(id.public_cert_armored.as_bytes(), None).unwrap();
    assert!(r2.valid);
    assert_eq!(r2.tier, VerificationTier::Tier2CertOnly);
    assert!(!r2.png_verified);

    // Tampered PNG (1 bit flipped) MUST fail Tier 1
    let mut bad_rgba = rgba.clone();
    bad_rgba[1024] ^= 0x01;
    let bad_png = encode_canonical_png(&bad_rgba).unwrap();
    let r_bad = verify_certificate(id.public_cert_armored.as_bytes(), Some(&bad_png)).unwrap();
    assert!(!r_bad.valid);
    assert_eq!(r_bad.tier, VerificationTier::Failed);
    assert!(!r_bad.png_verified);

    // Bundle round-trip & Tier 1 verification
    let bundle = VkpBundle {
        version: VKP_VERSION,
        suite_id: SUITE_ID_BYTE,
        base_public_key: id.base_public_key,
        public_key: id.public_key,
        image_sha256: id.image_hash,
        png_bytes: png.clone(),
        openpgp_cert: Some(id.public_cert_binary.clone()),
    };
    let bundle_bytes = bundle.to_bytes().unwrap();
    let rb = verify_bundle(&bundle_bytes).unwrap();
    assert!(rb.valid);
    assert_eq!(rb.tier, VerificationTier::Tier1FullPng);
    assert_eq!(
        rb.fingerprint.as_deref(),
        Some(hex::encode(id.fingerprint).as_str())
    );

    // Detached & Cleartext signing and verification
    let msg = b"Visual Key Protocol test payload\nline 2";
    let detached =
        sign_detached(id.secret_cert_armored.as_bytes(), None, msg, 1_735_000_010).unwrap();
    assert!(verify_detached(id.public_cert_armored.as_bytes(), msg, detached.as_bytes()).unwrap());
    assert!(!verify_detached(
        id.public_cert_armored.as_bytes(),
        b"tampered",
        detached.as_bytes()
    )
    .unwrap());

    let clear_text = "Hello VKP!\n- dash line should be escaped\nEnd.";
    let signed_clear = sign_cleartext(
        id.secret_cert_armored.as_bytes(),
        None,
        clear_text,
        1_735_000_011,
    )
    .unwrap();
    let (ok, extracted) =
        verify_cleartext(id.public_cert_armored.as_bytes(), &signed_clear).unwrap();
    assert!(ok);
    assert_eq!(extracted, clear_text);

    // 2. Passphrase-encrypted identity (S2K usage 0xFE, AES-256-CFB + SHA-256)
    let mut enc_params = KeygenParams::new(
        "Bob VKP <bob@example.com>",
        VkpSeed([0x22u8; 32]),
        1_735_000_020,
    );
    enc_params.passphrase = Some(b"correct-horse-battery-staple");
    enc_params.s2k_salt = [1, 2, 3, 4, 5, 6, 7, 8];
    enc_params.s2k_iv = [9; 16];
    enc_params.s2k_count_byte = 0x60; // fast for unit tests

    let enc_id = generate_identity_from_png(&png, enc_params).unwrap();
    // Wrong passphrase must fail
    assert!(sign_detached(
        enc_id.secret_cert_armored.as_bytes(),
        Some(b"wrong-pass"),
        msg,
        1_735_000_025
    )
    .is_err());
    // Correct passphrase must succeed and verify
    let sig_enc = sign_detached(
        enc_id.secret_cert_armored.as_bytes(),
        Some(b"correct-horse-battery-staple"),
        msg,
        1_735_000_025,
    )
    .unwrap();
    assert!(verify_detached(
        enc_id.public_cert_armored.as_bytes(),
        msg,
        sig_enc.as_bytes()
    )
    .unwrap());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn prop_derivation_verifies_and_rejects_bitflips(
        seed_bytes in any::<[u8; 32]>(),
        img_hash in any::<[u8; 32]>(),
        flip_idx in 0usize..32,
        flip_bit in 0u8..8,
    ) {
        let kp = derive_keypair(&VkpSeed(seed_bytes), &img_hash).unwrap();
        prop_assert!(verify_derivation(&kp.base_public_key, &kp.public_key, &img_hash).unwrap());

        let mut bad_hash = img_hash;
        bad_hash[flip_idx] ^= 1u8 << flip_bit;
        prop_assert!(!verify_derivation(&kp.base_public_key, &kp.public_key, &bad_hash).unwrap());
    }
}
