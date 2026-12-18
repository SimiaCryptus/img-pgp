use std::fs;
use std::process::Command;
use vkp_core::*;

fn gpg_available() -> bool {
    Command::new("gpg")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn gpg_bidirectional_interoperability() {
    if !gpg_available() {
        eprintln!("skipping gpg_bidirectional_interoperability: gpg not installed");
        return;
    }

    let tmp = std::env::temp_dir().join(format!("vkp-gpg-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let rgba = synthetic_test_rgba(42);
    let png = encode_canonical_png(&rgba).unwrap();
    let params = KeygenParams::new(
        "GPG Interop <interop@vkp.example>",
        VkpSeed([0x33u8; 32]),
        1_735_000_100,
    );
    let id = generate_identity_from_png(&png, params).unwrap();

    let pub_path = tmp.join("pub.asc");
    let sec_path = tmp.join("sec.asc");
    let msg_path = tmp.join("msg.txt");
    let sig_path = tmp.join("msg.txt.asc");
    let clear_path = tmp.join("clear.asc");
    let gpg_sig_path = tmp.join("gpg.sig.asc");

    fs::write(&pub_path, &id.public_cert_armored).unwrap();
    fs::write(&sec_path, id.secret_cert_armored.as_bytes()).unwrap();
    let message = b"Hello from VKP <-> GnuPG 2.4 interop!\n";
    fs::write(&msg_path, message).unwrap();

    let detached = sign_detached(
        id.secret_cert_armored.as_bytes(),
        None,
        message,
        1_735_000_101,
    )
    .unwrap();
    fs::write(&sig_path, &detached).unwrap();

    let cleartext = sign_cleartext(
        id.secret_cert_armored.as_bytes(),
        None,
        "Hello cleartext!\n- dash line\nDone.",
        1_735_000_102,
    )
    .unwrap();
    fs::write(&clear_path, &cleartext).unwrap();

    // 1. Import public key into GnuPG
    let out = Command::new("gpg")
        .env("GNUPGHOME", &tmp)
        .args(["--batch", "--yes", "--import"])
        .arg(&pub_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gpg --import pub.asc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Verify fingerprint matches GnuPG's computed fingerprint
    let list_out = Command::new("gpg")
        .env("GNUPGHOME", &tmp)
        .args(["--batch", "--with-colons", "--list-keys"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    let expected_fpr = hex::encode_upper(id.fingerprint);
    assert!(
        list_str.contains(&expected_fpr),
        "GPG fingerprint mismatch! Expected {expected_fpr} in:\n{list_str}"
    );
    assert!(
        list_str.contains("uat:"),
        "GPG did not recognize User Attribute (photo) in:\n{list_str}"
    );

    // 3. Verify VKP-generated detached signature with GnuPG
    let ver_det = Command::new("gpg")
        .env("GNUPGHOME", &tmp)
        .args(["--batch", "--verify"])
        .arg(&sig_path)
        .arg(&msg_path)
        .output()
        .unwrap();
    assert!(
        ver_det.status.success(),
        "gpg --verify detached sig failed:\nstderr: {}",
        String::from_utf8_lossy(&ver_det.stderr)
    );

    // 4. Verify VKP-generated cleartext signature with GnuPG
    let ver_clr = Command::new("gpg")
        .env("GNUPGHOME", &tmp)
        .args(["--batch", "--verify"])
        .arg(&clear_path)
        .output()
        .unwrap();
    assert!(
        ver_clr.status.success(),
        "gpg --verify cleartext sig failed:\nstderr: {}",
        String::from_utf8_lossy(&ver_clr.stderr)
    );

    // 5. Import secret key into GnuPG and have GnuPG sign a message, then verify with vkp-core
    let imp_sec = Command::new("gpg")
        .env("GNUPGHOME", &tmp)
        .args([
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--import",
        ])
        .arg(&sec_path)
        .output()
        .unwrap();
    assert!(
        imp_sec.status.success(),
        "gpg --import sec.asc failed:\nstderr: {}",
        String::from_utf8_lossy(&imp_sec.stderr)
    );

    let gpg_sign = Command::new("gpg")
        .env("GNUPGHOME", &tmp)
        .args([
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--digest-algo",
            "SHA256",
            "--armor",
            "--detach-sign",
            "-o",
        ])
        .arg(&gpg_sig_path)
        .arg(&msg_path)
        .output()
        .unwrap();
    assert!(
        gpg_sign.status.success(),
        "gpg --detach-sign failed:\nstderr: {}",
        String::from_utf8_lossy(&gpg_sign.stderr)
    );

    let gpg_sig_bytes = fs::read(&gpg_sig_path).unwrap();
    assert!(
        verify_detached(id.public_cert_armored.as_bytes(), message, &gpg_sig_bytes).unwrap(),
        "vkp-core failed to verify signature produced by GnuPG!"
    );

    let _ = fs::remove_dir_all(&tmp);
}
