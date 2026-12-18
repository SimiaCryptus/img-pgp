# Visual Key Protocol (`img-pgp` / VKP)

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Live Studio](https://img.shields.io/badge/live-img--pgp.cognotik.com-38bdf8.svg)](https://img-pgp.cognotik.com/)

**OpenPGP-compatible asymmetric cryptographic identities bound to immutable 512×512 PNG images** — written in pure Rust with a `#![no_std]` core library, `img-pgp` CLI, C-ABI linkable library (`cdylib` + `staticlib` + `vkp.h`), zero-dependency WebAssembly module, and an offline-capable ES6 + HTML5 Studio UI.

> **Documentation**: [End-User Guide](COGNOTIK.md) · [Domain Model & Math](docs/model.md) · [File & Wire Formats](docs/format.md) · [CLI Reference](docs/cli.md) · [Embedding Guide](docs/embedding.md) · [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Onboarding](docs/onboarding.md) · [Contributing](CONTRIBUTING.md)

## Highlights

- **Image as a Mandatory Cryptographic Input**: A canonical 512×512 PNG is decoded deterministically to straight 8-bit RGBA (1,048,576 bytes, ignoring metadata/gamma/compression) and hashed into `H_img = SHA-256("VKP-v1-image" || RGBA)`.
- **Taproot-Style Key-Committed Derivation (NIST P-256)**: Defeats retroactive image substitution by hashing the base public key `Q = sG` directly into the RFC 9380 `expand_message_xmd` (SHA-256, `L = 48`) tweak:
  $$t = \text{HashToScalar}_{\text{P256}}\bigl(\text{enc}(Q) \parallel H_{\text{img}}\bigr), \qquad k = (s + t) \bmod n, \qquad P = Q + tG$$
- **100% OpenPGP v4 Compatible (`gpg` 2.4+)**: Exports standard ECDSA NIST P-256 OpenPGP public/secret keys carrying an embedded deterministic JFIF JPEG Photographic User Attribute (Tag 17), signed VKP Notation Data subpackets (Tag 20), and optional AES-256-CFB Iterated & Salted S2K (`0xFE`) passphrase protection.
- **Two Transparent Verification Tiers**:
  - **Tier 1 (`tier1_full_png`)**: Full structural verification via a self-contained `.vkp` bundle or `(pub.asc + 512×512 PNG)` — re-hashes every pixel, verifies `P = Q + tG`, and verifies OpenPGP self-certifications.
  - **Tier 2 (`tier2_cert_only`)**: Verifies OpenPGP self-certifications and `P = Q + tG` from an exported `.asc`/`.pgp` alone while clearly reporting that the lossless PNG was not supplied.
- **Four Distribution Targets**:
  - **`vkp-core`**: `#![no_std]` + `alloc` Rust library (with default `std`/`image-codecs` feature for PNG/JPEG).
  - **`img-pgp`**: Native Rust CLI binary.
  - **`vkp-ffi`**: Panic-safe C-ABI library (`libvkp.so` / `libvkp.a` + `include/vkp.h`).
  - **`vkp-wasm` + `web/`**: Zero-dependency `wasm32-unknown-unknown` module and static ES6 + HTML5 browser studio.

---

## Workspace Layout

```text
img-pgp/
├── Cargo.toml                      # Rust workspace manifest
├── deploy.sh                       # Build, test, and deploy web/ to S3 + CloudFront
├── entry.json                      # Cognotik Tools catalog entry
├── logo.svg                        # Tool icon
├── plan.md                         # Full VKP v1.0 protocol & architecture specification
├── idea.md                         # Original concept notes
├── crates/
│   ├── vkp-core/                   # Core #![no_std]+alloc library (crypto, image, OpenPGP v4, .vkp)
│   ├── vkp-cli/                    # `img-pgp` CLI binary
│   ├── vkp-ffi/                    # C-ABI linkable library (`cdylib` + `staticlib` + `include/vkp.h`)
│   └── vkp-wasm/                   # Zero-dependency `wasm32-unknown-unknown` cdylib
├── web/                            # Static ES6 + HTML5 Studio UI (`vkp.wasm`, no bundler)
├── test-vectors/                   # Deterministic VKP v1.0 reference test vectors
├── scripts/
│   ├── test-gpg-interop.sh         # Automated bidirectional GnuPG 2.4+ interoperability test
│   └── test-wasm.mjs               # Node.js WASM-vs-Native test-vector parity check
└── terraform/                      # AWS S3 + CloudFront + ACM + Route53 infrastructure
```

---

## Quickstart

### Build & Run Tests

```bash
# Run all Rust unit, property, and GnuPG interoperability tests
cargo test --workspace

# Verify #![no_std] + alloc core build
cargo check -p vkp-core --no-default-features

# Build the CLI
cargo build --release -p vkp-cli
```

### CLI Usage (`img-pgp`)

```bash
# Generate a VKP identity from a 512x512 PNG
img-pgp keygen \
  --image avatar-512.png \
  --user-id "Alice Example <alice@example.com>" \
  --out-pub alice.pub.asc \
  --out-sec alice.sec.asc \
  --out-bundle alice.vkp

# Verify a self-contained .vkp bundle (Tier 1)
img-pgp verify --bundle alice.vkp

# Verify an OpenPGP cert with its canonical 512x512 PNG (Tier 1) or alone (Tier 2)
img-pgp verify --cert alice.pub.asc --image avatar-512.png
img-pgp verify --cert alice.pub.asc

# Sign and verify messages (detached or cleartext)
img-pgp sign --sec alice.sec.asc --cleartext message.txt -o message.signed.asc
img-pgp verify-sig --cert alice.vkp --sig message.signed.asc
```

### GnuPG Interoperability

```bash
gpg --import alice.pub.asc
gpg --list-keys --list-options show-photos
gpg --verify message.signed.asc

# Run the automated bidirectional GnuPG 2.4+ test suite
./scripts/test-gpg-interop.sh
```

### C-ABI Library (`vkp-ffi`)

```bash
cargo build --release -p vkp-ffi
cc -Wall -Wextra -Werror \
  -Icrates/vkp-ffi/include \
  crates/vkp-ffi/tests/c_smoke.c \
  target/release/libvkp.a -lpthread -ldl -lm \
  -o c_smoke
./c_smoke test-vectors/vector1.png
```

### WebAssembly Studio UI (`web/`)

```bash
# Build web/vkp.wasm (requires: rustup target add wasm32-unknown-unknown)
./web/build-wasm.sh

# Verify WASM matches native test vectors byte-for-byte
node scripts/test-wasm.mjs

# Serve locally from any static HTTP server
python3 -m http.server 8080 --directory web
```

---

## Deployment (Terraform + S3 / CloudFront)

Infrastructure in [terraform/](terraform/) provisions a private S3 bucket, CloudFront distribution with Origin Access Control (OAC) and index/CORS functions, ACM TLS certificate (`us-east-1`), and Route53 `A`/`AAAA` alias records for `img-pgp.cognotik.com` (remote state in `s3://cognotik-terraform-state/img-pgp.cognotik.com/terraform.tfstate`).

```bash
# First-time provisioning + build + test + deploy
./deploy.sh --infra

# Subsequent deployments (rebuilds vkp.wasm, runs checks, syncs web/, invalidates CloudFront)
./deploy.sh

# Override bucket or skip checks if needed
BUCKET=custom.example.com ./deploy.sh --infra
SKIP_CHECK=1 ./deploy.sh
```

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
