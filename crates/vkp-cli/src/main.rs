use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use vkp_core::*;

#[derive(Parser)]
#[command(
    name = "img-pgp",
    version,
    about = "Visual Key Protocol (VKP): OpenPGP-compatible identities bound to 512x512 PNG images"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a VKP v1.0 OpenPGP identity from a 512x512 PNG image.
    Keygen {
        /// Path to a canonical 512x512 PNG image.
        #[arg(long)]
        image: PathBuf,
        /// OpenPGP User ID (e.g. "Alice Example <alice@example.com>").
        #[arg(long)]
        user_id: String,
        /// Output path for ASCII-armored public key (.asc).
        #[arg(long)]
        out_pub: Option<PathBuf>,
        /// Output path for ASCII-armored secret key (.asc).
        #[arg(long)]
        out_sec: Option<PathBuf>,
        /// Output path for self-contained .vkp binary bundle.
        #[arg(long)]
        out_bundle: Option<PathBuf>,
        /// Optional environment variable containing secret-key passphrase.
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Optional passphrase directly on CLI (for testing/automation only).
        #[arg(long)]
        passphrase: Option<String>,
        /// Optional 64-char hex seed for deterministic key generation.
        #[arg(long)]
        seed_hex: Option<String>,
        /// Optional Unix timestamp (defaults to current UTC time).
        #[arg(long)]
        timestamp: Option<u32>,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },

    /// Verify a VKP OpenPGP certificate (Tier 2, or Tier 1 with --image) or a .vkp bundle (Tier 1).
    Verify {
        /// Path to OpenPGP public certificate (.asc or .pgp).
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Optional canonical 512x512 PNG for Tier 1 verification alongside --cert.
        #[arg(long)]
        image: Option<PathBuf>,
        /// Path to self-contained .vkp binary bundle.
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Emit machine-readable JSON report.
        #[arg(long)]
        json: bool,
    },

    /// Inspect a VKP certificate or .vkp bundle and optionally extract embedded images.
    Inspect {
        /// Path to OpenPGP certificate (.asc/.pgp) or .vkp bundle.
        input: PathBuf,
        /// Extract embedded OpenPGP JPEG photo to this path.
        #[arg(long)]
        extract_jpeg: Option<PathBuf>,
        /// Extract embedded lossless 512x512 PNG (from .vkp bundle) to this path.
        #[arg(long)]
        extract_png: Option<PathBuf>,
        /// Extract embedded OpenPGP public certificate (from .vkp bundle) to this path (.asc).
        #[arg(long)]
        extract_cert: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Sign a file or stdin with a VKP secret key.
    Sign {
        /// Path to VKP secret key (.asc or .pgp).
        #[arg(long)]
        sec: PathBuf,
        /// Optional environment variable containing secret-key passphrase.
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Optional passphrase directly on CLI.
        #[arg(long)]
        passphrase: Option<String>,
        /// Produce a cleartext signed message instead of a detached signature.
        #[arg(long)]
        cleartext: bool,
        /// Optional Unix timestamp (defaults to current UTC time).
        #[arg(long)]
        timestamp: Option<u32>,
        /// Input file (omit or use '-' for stdin).
        input: Option<PathBuf>,
        /// Output file (defaults to stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Verify a detached or cleartext OpenPGP signature against a VKP public key or .vkp bundle.
    VerifySig {
        /// Path to VKP public certificate (.asc/.pgp) or .vkp bundle.
        #[arg(long)]
        cert: PathBuf,
        /// Optional 512x512 PNG to also enforce Tier 1 identity verification.
        #[arg(long)]
        image: Option<PathBuf>,
        /// Path to signature file (detached .asc or cleartext signed message).
        #[arg(long)]
        sig: PathBuf,
        /// Input message file (required for detached signatures; omit for cleartext).
        input: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Pack an OpenPGP public certificate and its canonical 512x512 PNG into a .vkp bundle.
    Bundle {
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        image: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Unpack a .vkp bundle into its canonical PNG and armored OpenPGP public certificate.
    Unbundle {
        input: PathBuf,
        #[arg(long)]
        out_png: PathBuf,
        #[arg(long)]
        out_cert: Option<PathBuf>,
    },

    /// Strip metadata and normalize a 512x512 PNG into canonical RGBA PNG, printing H_img.
    Canonicalize {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Emit deterministic VKP v1.0 reference test vectors as JSON.
    Vectors {
        /// Optional output directory to also write vector PNG, .asc, and .vkp files.
        #[arg(long)]
        write_dir: Option<PathBuf>,
    },
}

fn now_unix() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn resolve_passphrase(
    pass: Option<String>,
    env_var: Option<String>,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(p) = pass {
        return Ok(Some(p.into_bytes()));
    }
    if let Some(var) = env_var {
        let val =
            std::env::var(&var).map_err(|_| format!("environment variable {var} is not set"))?;
        return Ok(Some(val.into_bytes()));
    }
    Ok(None)
}

fn read_input_bytes(path: Option<PathBuf>) -> Result<Vec<u8>, String> {
    match path {
        Some(p) if p.as_os_str() != "-" => {
            fs::read(&p).map_err(|e| format!("failed to read {}: {e}", p.display()))
        }
        _ => {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
            Ok(buf)
        }
    }
}

fn is_vkp_bundle(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == VKP_BUNDLE_MAGIC
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Keygen {
            image,
            user_id,
            out_pub,
            out_sec,
            out_bundle,
            passphrase_env,
            passphrase,
            seed_hex,
            timestamp,
            json,
        } => {
            let png_bytes =
                fs::read(&image).map_err(|e| format!("failed to read {}: {e}", image.display()))?;
            let mut seed_bytes = [0u8; 32];
            if let Some(sh) = seed_hex {
                let decoded =
                    hex::decode(sh.trim()).map_err(|e| format!("invalid --seed-hex: {e}"))?;
                if decoded.len() != 32 {
                    return Err("--seed-hex must be exactly 64 hex characters (32 bytes)".into());
                }
                seed_bytes.copy_from_slice(&decoded);
            } else {
                getrandom::getrandom(&mut seed_bytes).map_err(|e| format!("CSPRNG error: {e}"))?;
            }

            let created_at = timestamp.unwrap_or_else(now_unix);
            let pass_opt = resolve_passphrase(passphrase, passphrase_env)?;

            let mut params = KeygenParams::new(&user_id, VkpSeed(seed_bytes), created_at);
            if let Some(ref p) = pass_opt {
                params.passphrase = Some(p.as_slice());
                getrandom::getrandom(&mut params.s2k_salt)
                    .map_err(|e| format!("CSPRNG error: {e}"))?;
                getrandom::getrandom(&mut params.s2k_iv)
                    .map_err(|e| format!("CSPRNG error: {e}"))?;
            }

            let id = generate_identity_from_png(&png_bytes, params).map_err(|e| e.to_string())?;

            if let Some(p) = &out_pub {
                fs::write(p, &id.public_cert_armored)
                    .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
            }
            if let Some(p) = &out_sec {
                fs::write(p, id.secret_cert_armored.as_bytes())
                    .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
            }
            if let Some(p) = &out_bundle {
                let bundle = VkpBundle {
                    version: VKP_VERSION,
                    suite_id: SUITE_ID_BYTE,
                    base_public_key: id.base_public_key,
                    public_key: id.public_key,
                    image_sha256: id.image_hash,
                    png_bytes,
                    openpgp_cert: Some(id.public_cert_binary.clone()),
                };
                let bytes = bundle.to_bytes().map_err(|e| e.to_string())?;
                fs::write(p, bytes).map_err(|e| format!("failed to write {}: {e}", p.display()))?;
            }

            if json {
                let obj = serde_json::json!({
                    "fingerprint": hex::encode(id.fingerprint),
                    "key_id": hex::encode(id.key_id),
                    "user_id": id.user_id,
                    "created_at": id.created_at,
                    "suite": SUITE_ID_STR,
                    "image_sha256": hex::encode(id.image_hash),
                    "base_public_key": hex::encode(id.base_public_key),
                    "tweak_scalar": hex::encode(id.tweak_scalar),
                    "public_key": hex::encode(id.public_key),
                    "jpeg_bytes": id.jpeg_photo.len(),
                });
                println!("{}", serde_json::to_string_pretty(&obj).unwrap());
            } else {
                println!("Generated VKP v{VKP_VERSION} identity ({SUITE_ID_STR})");
                println!("  User ID:     {}", id.user_id);
                println!("  Fingerprint: {}", hex::encode_upper(id.fingerprint));
                println!("  Key ID:      {}", hex::encode_upper(id.key_id));
                println!("  H_img:       {}", hex::encode(id.image_hash));
                println!("  Base Key Q:  {}", hex::encode(id.base_public_key));
                println!("  Public Key P:{}", hex::encode(id.public_key));
                if out_pub.is_none() && out_sec.is_none() && out_bundle.is_none() {
                    println!("\n{}", id.public_cert_armored);
                }
            }
            Ok(())
        }

        Commands::Verify {
            cert,
            image,
            bundle,
            json,
        } => {
            let report = if let Some(b_path) = bundle {
                let bytes = fs::read(&b_path)
                    .map_err(|e| format!("failed to read {}: {e}", b_path.display()))?;
                verify_bundle(&bytes).map_err(|e| e.to_string())?
            } else if let Some(c_path) = cert {
                let cert_bytes = fs::read(&c_path)
                    .map_err(|e| format!("failed to read {}: {e}", c_path.display()))?;
                let png_opt = match image {
                    Some(i_path) => Some(
                        fs::read(&i_path)
                            .map_err(|e| format!("failed to read {}: {e}", i_path.display()))?,
                    ),
                    None => None,
                };
                verify_certificate(&cert_bytes, png_opt.as_deref()).map_err(|e| e.to_string())?
            } else {
                return Err(
                    "provide either --bundle <file.vkp> or --cert <pub.asc> [--image <file.png>]"
                        .into(),
                );
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Verification: {} ({:?})",
                    if report.valid { "VALID" } else { "FAILED" },
                    report.tier
                );
                if let Some(uid) = &report.user_id {
                    println!("  User ID:     {uid}");
                }
                if let Some(fp) = &report.fingerprint {
                    println!("  Fingerprint: {}", fp.to_uppercase());
                }
                for chk in &report.checks {
                    println!(
                        "  [{}] {}: {}",
                        if chk.passed { "PASS" } else { "FAIL" },
                        chk.name,
                        chk.detail
                    );
                }
            }

            if report.valid {
                Ok(())
            } else {
                Err("verification failed".into())
            }
        }

        Commands::Inspect {
            input,
            extract_jpeg,
            extract_png,
            extract_cert,
            json,
        } => {
            let bytes =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            if is_vkp_bundle(&bytes) {
                let bundle = VkpBundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
                let report = verify_bundle(&bytes).map_err(|e| e.to_string())?;
                if let Some(p) = extract_png {
                    fs::write(&p, &bundle.png_bytes)
                        .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
                }
                if let Some(cert_bin) = &bundle.openpgp_cert {
                    if let Some(p) = extract_cert {
                        let armored = encode_armor(ARMOR_PUBLIC_KEY, cert_bin);
                        fs::write(&p, armored)
                            .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
                    }
                    if let Some(p) = extract_jpeg {
                        let parsed = parse_public_cert(cert_bin).map_err(|e| e.to_string())?;
                        if let Some(jpg) = parsed.jpeg_photo {
                            fs::write(&p, jpg)
                                .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
                        }
                    }
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    println!(
                        "VKP Bundle v{} (suite 0x{:02x})",
                        bundle.version, bundle.suite_id
                    );
                    println!("  Valid:       {} ({:?})", report.valid, report.tier);
                    println!("  PNG Size:    {} bytes", bundle.png_bytes.len());
                    println!("  H_img:       {}", hex::encode(bundle.image_sha256));
                    println!("  Base Key Q:  {}", hex::encode(bundle.base_public_key));
                    println!("  Public Key P:{}", hex::encode(bundle.public_key));
                    if let Some(fp) = &report.fingerprint {
                        println!("  Fingerprint: {}", fp.to_uppercase());
                    }
                    if let Some(uid) = &report.user_id {
                        println!("  User ID:     {uid}");
                    }
                }
            } else {
                let parsed = parse_public_cert(&bytes).map_err(|e| e.to_string())?;
                let report = verify_certificate(&bytes, None).map_err(|e| e.to_string())?;
                if let Some(p) = extract_jpeg {
                    let jpg = parsed
                        .jpeg_photo
                        .as_ref()
                        .ok_or_else(|| "certificate contains no embedded JPEG photo".to_string())?;
                    fs::write(&p, jpg)
                        .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    println!("OpenPGP VKP Certificate");
                    println!(
                        "  User ID:     {}",
                        parsed.user_id.as_deref().unwrap_or("<none>")
                    );
                    println!("  Fingerprint: {}", hex::encode_upper(parsed.fingerprint));
                    println!("  Key ID:      {}", hex::encode_upper(parsed.key_id));
                    println!(
                        "  Public Key P:{}",
                        hex::encode(parsed.public_key_compressed)
                    );
                    println!(
                        "  Embedded JPG:{}",
                        parsed
                            .jpeg_photo
                            .as_ref()
                            .map(|j| format!("{} bytes", j.len()))
                            .unwrap_or_else(|| "none".into())
                    );
                    println!("  Valid (Tier2): {}", report.valid);
                }
            }
            Ok(())
        }

        Commands::Sign {
            sec,
            passphrase_env,
            passphrase,
            cleartext,
            timestamp,
            input,
            output,
        } => {
            let sec_bytes =
                fs::read(&sec).map_err(|e| format!("failed to read {}: {e}", sec.display()))?;
            let pass_opt = resolve_passphrase(passphrase, passphrase_env)?;
            let data = read_input_bytes(input)?;
            let ts = timestamp.unwrap_or_else(now_unix);

            let signed = if cleartext {
                let text = String::from_utf8(data)
                    .map_err(|_| "cleartext input must be valid UTF-8".to_string())?;
                sign_cleartext(&sec_bytes, pass_opt.as_deref(), &text, ts)
                    .map_err(|e| e.to_string())?
            } else {
                sign_detached(&sec_bytes, pass_opt.as_deref(), &data, ts)
                    .map_err(|e| e.to_string())?
            };

            if let Some(out_path) = output {
                fs::write(&out_path, signed)
                    .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
            } else {
                print!("{signed}");
            }
            Ok(())
        }

        Commands::VerifySig {
            cert,
            image,
            sig,
            input,
            json,
        } => {
            let cert_file_bytes =
                fs::read(&cert).map_err(|e| format!("failed to read {}: {e}", cert.display()))?;
            let (pub_cert_bytes, id_report) = if is_vkp_bundle(&cert_file_bytes) {
                let b = VkpBundle::from_bytes(&cert_file_bytes).map_err(|e| e.to_string())?;
                let rep = verify_bundle(&cert_file_bytes).map_err(|e| e.to_string())?;
                let c = b.openpgp_cert.ok_or_else(|| {
                    "bundle does not contain an embedded OpenPGP certificate".to_string()
                })?;
                (c, rep)
            } else {
                let png_opt = match image {
                    Some(p) => Some(
                        fs::read(&p).map_err(|e| format!("failed to read {}: {e}", p.display()))?,
                    ),
                    None => None,
                };
                let rep = verify_certificate(&cert_file_bytes, png_opt.as_deref())
                    .map_err(|e| e.to_string())?;
                (cert_file_bytes, rep)
            };

            let sig_bytes =
                fs::read(&sig).map_err(|e| format!("failed to read {}: {e}", sig.display()))?;
            let sig_valid = if let Some(msg_path) = input {
                let msg = fs::read(&msg_path)
                    .map_err(|e| format!("failed to read {}: {e}", msg_path.display()))?;
                verify_detached(&pub_cert_bytes, &msg, &sig_bytes).map_err(|e| e.to_string())?
            } else {
                let text = String::from_utf8(sig_bytes)
                    .map_err(|_| "cleartext signature must be valid UTF-8 (or pass message file for detached)".to_string())?;
                let (ok, _) =
                    verify_cleartext(&pub_cert_bytes, &text).map_err(|e| e.to_string())?;
                ok
            };

            let overall = sig_valid && id_report.valid;
            if json {
                let obj = serde_json::json!({
                    "valid": overall,
                    "signature_valid": sig_valid,
                    "identity": id_report,
                });
                println!("{}", serde_json::to_string_pretty(&obj).unwrap());
            } else {
                println!(
                    "Signature: {} | Identity: {} ({:?})",
                    if sig_valid { "VALID" } else { "INVALID" },
                    if id_report.valid { "VALID" } else { "INVALID" },
                    id_report.tier
                );
            }

            if overall {
                Ok(())
            } else {
                Err("signature or identity verification failed".into())
            }
        }

        Commands::Bundle {
            cert,
            image,
            output,
        } => {
            let cert_bytes =
                fs::read(&cert).map_err(|e| format!("failed to read {}: {e}", cert.display()))?;
            let png_bytes =
                fs::read(&image).map_err(|e| format!("failed to read {}: {e}", image.display()))?;
            let report =
                verify_certificate(&cert_bytes, Some(&png_bytes)).map_err(|e| e.to_string())?;
            if !report.valid {
                return Err("cannot bundle: certificate and PNG failed Tier 1 verification".into());
            }
            let parsed = parse_public_cert(&cert_bytes).map_err(|e| e.to_string())?;
            let raw_cert = decode_armor_or_binary(&cert_bytes).map_err(|e| e.to_string())?;
            let q_hex = report
                .base_public_key_hex
                .ok_or("missing base public key")?;
            let h_hex = report.image_sha256_hex.ok_or("missing image sha256")?;
            let mut q = [0u8; 33];
            q.copy_from_slice(&hex::decode(q_hex).map_err(|e| e.to_string())?);
            let mut h = [0u8; 32];
            h.copy_from_slice(&hex::decode(h_hex).map_err(|e| e.to_string())?);

            let bundle = VkpBundle {
                version: VKP_VERSION,
                suite_id: SUITE_ID_BYTE,
                base_public_key: q,
                public_key: parsed.public_key_compressed,
                image_sha256: h,
                png_bytes,
                openpgp_cert: Some(raw_cert),
            };
            let out_bytes = bundle.to_bytes().map_err(|e| e.to_string())?;
            fs::write(&output, out_bytes)
                .map_err(|e| format!("failed to write {}: {e}", output.display()))?;
            println!("Wrote verified VKP bundle to {}", output.display());
            Ok(())
        }

        Commands::Unbundle {
            input,
            out_png,
            out_cert,
        } => {
            let bytes =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let bundle = VkpBundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
            fs::write(&out_png, &bundle.png_bytes)
                .map_err(|e| format!("failed to write {}: {e}", out_png.display()))?;
            if let Some(c_path) = out_cert {
                let cert_bin = bundle
                    .openpgp_cert
                    .ok_or_else(|| "bundle contains no embedded OpenPGP certificate".to_string())?;
                let armored = encode_armor(ARMOR_PUBLIC_KEY, &cert_bin);
                fs::write(&c_path, armored)
                    .map_err(|e| format!("failed to write {}: {e}", c_path.display()))?;
            }
            Ok(())
        }

        Commands::Canonicalize {
            input,
            output,
            json,
        } => {
            let png_bytes =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let (rgba, hash) = canonicalize_and_hash_png(&png_bytes).map_err(|e| e.to_string())?;
            if let Some(out_path) = output {
                let clean_png = encode_canonical_png(&rgba).map_err(|e| e.to_string())?;
                fs::write(&out_path, clean_png)
                    .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
            }
            if json {
                let obj = serde_json::json!({
                    "width": CANONICAL_WIDTH,
                    "height": CANONICAL_HEIGHT,
                    "rgba_bytes": CANONICAL_RGBA_LEN,
                    "image_sha256": hex::encode(hash),
                });
                println!("{}", serde_json::to_string_pretty(&obj).unwrap());
            } else {
                println!("{}", hex::encode(hash));
            }
            Ok(())
        }

        Commands::Vectors { write_dir } => {
            let rgba = synthetic_test_rgba(1);
            let png = encode_canonical_png(&rgba).map_err(|e| e.to_string())?;
            let seed = [0x01u8; 32];
            let ts = 1_735_000_000u32;
            let uid = "VKP Vector 1 <vector1@vkp.cognotik.com>";
            let params = KeygenParams::new(uid, VkpSeed(seed), ts);
            let id = generate_identity_from_png(&png, params).map_err(|e| e.to_string())?;
            let msg = "VKP v1.0 deterministic test vector message";
            let detached_sig =
                sign_detached(id.secret_cert_armored.as_bytes(), None, msg.as_bytes(), ts)
                    .map_err(|e| e.to_string())?;

            let bundle = VkpBundle {
                version: VKP_VERSION,
                suite_id: SUITE_ID_BYTE,
                base_public_key: id.base_public_key,
                public_key: id.public_key,
                image_sha256: id.image_hash,
                png_bytes: png.clone(),
                openpgp_cert: Some(id.public_cert_binary.clone()),
            };
            let bundle_bytes = bundle.to_bytes().map_err(|e| e.to_string())?;

            let vector_json = serde_json::json!({
                "version": VKP_VERSION,
                "suite": SUITE_ID_STR,
                "user_id": uid,
                "timestamp": ts,
                "seed_hex": hex::encode(seed),
                "synthetic_rgba_tag": 1,
                "image_sha256": hex::encode(id.image_hash),
                "base_public_key": hex::encode(id.base_public_key),
                "tweak_scalar": hex::encode(id.tweak_scalar),
                "public_key": hex::encode(id.public_key),
                "fingerprint": hex::encode(id.fingerprint),
                "key_id": hex::encode(id.key_id),
                "message": msg,
                "detached_signature": detached_sig,
            });

            if let Some(dir) = write_dir {
                fs::create_dir_all(&dir)
                    .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
                fs::write(dir.join("vector1.png"), &png).map_err(|e| e.to_string())?;
                fs::write(dir.join("vector1.pub.asc"), &id.public_cert_armored)
                    .map_err(|e| e.to_string())?;
                fs::write(
                    dir.join("vector1.sec.asc"),
                    id.secret_cert_armored.as_bytes(),
                )
                .map_err(|e| e.to_string())?;
                fs::write(dir.join("vector1.vkp"), &bundle_bytes).map_err(|e| e.to_string())?;
                fs::write(
                    dir.join("vector1.json"),
                    serde_json::to_string_pretty(&vector_json).unwrap(),
                )
                .map_err(|e| e.to_string())?;
            }

            println!("{}", serde_json::to_string_pretty(&vector_json).unwrap());
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
