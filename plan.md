# Visual Key Protocol (`img-pgp` / VKP) — Architecture & Implementation Plan

## 1. Vision & Architectural Summary

**Visual Key Protocol (VKP)** (`img-pgp`) binds an asymmetric cryptographic identity to an immutable **512×512 PNG image** as a mandatory mathematical input to key derivation—not merely as optional profile metadata—while remaining **100% backward-compatible with standard OpenPGP** (`gpg`, Sequoia, OpenPGP.js).

Rather than inventing an incompatible replacement for PGP, VKP v1.0 is implemented as:

1. A **deterministic cryptographic key-derivation profile** that binds a canonical 512×512 RGBA pixel buffer into a NIST P-256 ECDSA keypair using a Taproot-style key-committed tweak.
2. An **OpenPGP v4 certificate & signature codec** that exports standard ECDSA P-256 public/secret keys carrying an embedded deterministic JPEG photographic User Attribute (Tag 17) and signed VKP Notation Data subpackets (Tag 20).
3. A **canonical binary `.vkp` bundle format** for lossless, self-contained distribution of the exact 512×512 PNG alongside the derived public key material.

### Target Deliverables (`arch`)

Following the workspace conventions established in sibling tools (such as `Tools/tools/entropy-codec/`), the project is structured as a single Cargo workspace plus a zero-bundler static web app:

| Component      | Target                                                                        | Purpose                                                                                                  |
| :------------- | :---------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------- |
| **`vkp-core`** | Rust library (`#![no_std]` + `alloc` core; `std` feature for PNG/JPEG codecs) | Cryptographic derivation, canonical image hashing, OpenPGP v4 packet codec, `.vkp` bundles, verification |
| **`vkp-cli`**  | Native Rust CLI binary (`img-pgp`)                                            | Keygen, verification, inspection, signing, bundle packing/unpacking, test-vector generation              |
| **`vkp-ffi`**  | C-ABI linkable library (`cdylib` + `staticlib` + `vkp.h`)                     | Embeddable C/C++/Python/Go bindings with caller-safe buffer APIs and `cbindgen` header                   |
| **`vkp-wasm`** | Zero-dependency `wasm32-unknown-unknown` `cdylib` (`web/vkp.wasm`)            | Direct linear-memory WASM module (no `wasm-bindgen` or JS bundler required)                              |
| **`web/`**     | Static ES6 + HTML5 UI                                                         | Offline-capable browser studio for creating, inspecting, verifying, and signing with VKP identities      |

---

## 2. Protocol Specification (VKP v1.0)

This section resolves all outstanding specification decisions from `idea.md` and fixes the retroactive-tweak vulnerability identified in `idea.md` §5.

### 2.1 Cryptographic Suite (`vkp-v1-p256-sha256`)

| Parameter                    | Specification                                                                                                                |
| :--------------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| **Suite ID**                 | String: `"p256-sha256"` / Binary enum: `0x01`                                                                                |
| **Elliptic Curve**           | **NIST P-256 (`secp256r1`)**, prime order $n$, standard generator $G$                                                        |
| **Curve OID**                | ASN.1 `1.2.840.10045.3.1.7`; OpenPGP wire octets (8 bytes): `2A 86 48 CE 3D 03 01 07`                                        |
| **Hash Function**            | **SHA-256** (OpenPGP Hash Algorithm ID `8`)                                                                                  |
| **Signature Scheme**         | **ECDSA over P-256 with SHA-256** (OpenPGP Public-Key Algorithm ID `19`) using **RFC 6979** deterministic nonces             |
| **Hash-to-Scalar**           | **RFC 9380 `expand_message_xmd` with SHA-256**, $L = 48$ bytes, reduced modulo $n$ (eliminates modular bias to $< 2^{-128}$) |
| **Point Encoding (VKP)**     | SEC1 **compressed** (33 bytes: `0x02`/`0x03                                                                                  |     | X`) for derivations, notations, and `.vkp` bundles |
| **Point Encoding (OpenPGP)** | SEC1 **uncompressed** (65 bytes: `0x04                                                                                       |     | X                                                  |     | Y`) wrapped as an OpenPGP MPI (`0x02 0x03 0x04 |     | X   |     | Y`) for universal GnuPG compatibility |

> **Why NIST P-256 instead of Ed25519?**
> OpenPGP Ed25519 keys store a 32-byte _seed_ that is expanded via SHA-512 and clamped before scalar multiplication (RFC 8032), so additive scalar tweaking ($k = s + t \bmod n$) cannot produce a standard Ed25519 seed. ECDSA P-256 private keys are raw scalars in $[1, n-1]$, making additive tweaking directly compatible with standard OpenPGP secret-key packets and GnuPG.

### 2.2 Image Canonicalization & Hashing

A valid VKP source image MUST satisfy all of the following rules:

1. **Container**: Valid PNG (RFC 2083) starting with signature `89 50 4E 47 0D 0A 1A 0A`.
2. **Dimensions**: `IHDR` width MUST equal `512` and height MUST equal `512`. Implementations MUST check dimensions from `IHDR` _before_ allocating pixel buffers and reject non-512×512 images rather than silently resizing during verification.
3. **Deterministic Pixel Decoding**:
   - Supported PNG color types: Grayscale (0), Truecolor (2), Indexed-color (3), Grayscale+Alpha (4), Truecolor+Alpha (6), across standard bit depths (1, 2, 4, 8, 16) and non-interlaced or Adam7-interlaced encoding.
   - Normalize deterministically to **8-bit straight (non-premultiplied) RGBA**:
     - Bit depths `< 8` expanded to 8-bit via standard bit replication (`(v * 255) / ((1 << depth) - 1)`).
     - Bit depth `16` reduced deterministically to 8-bit via most-significant byte (`u16 >> 8`).
     - Grayscale expanded as `(G, G, G, 255)`; Grayscale+Alpha as `(G, G, G, A)`.
     - Palette (`PLTE`) and transparency (`tRNS`) chunks applied deterministically to RGBA.
   - **Ancillary chunks ignored**: `gAMA`, `cHRM`, `sRGB`, `iCCP`, `pHYs`, `tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`, and compression level/filter choices MUST NOT alter the canonical pixel output. Color-management transforms are explicitly disabled during canonical decoding so that identical PNG pixel values produce identical hashes across every OS, browser, and CPU.
4. **Canonical Byte Buffer**: Row-major (top-to-bottom, left-to-right), 4 bytes per pixel (`R, G, B, A`), totaling exactly $512 \times 512 \times 4 = 1{,}048{,}576$ bytes.
5. **Image Digest**:
   $$H_{\text{img}} = \text{SHA-256}\bigl(\texttt{"VKP-v1-image"} \parallel \text{RGBA}(I)\bigr)$$
   where `"VKP-v1-image"` is the 12-byte ASCII prefix (`56 4B 50 2D 76 31 2D 69 6D 61 67 65`).

#### Deterministic JPEG Conversion for OpenPGP Photo Attribute

OpenPGP User Attribute packets (Tag 17, Subpacket Type 1) standardize JPEG (`0x01`) for photographic identities. To generate the embedded OpenPGP photo deterministically from the canonical 512×512 RGBA buffer:

1. Flatten alpha onto opaque white (`#FFFFFF`) using exact integer arithmetic per channel:
   $$c_{\text{rgb}} = \left\lfloor \frac{c \cdot \alpha + 255 \cdot (255 - \alpha) + 127}{255} \right\rfloor$$
2. Encode as baseline JFIF JPEG (`4:2:0` chroma subsampling, quality `85`, no EXIF/COM/ICC markers) using pure-Rust `jpeg-encoder`.

### 2.3 Key Derivation & Fixing the Retroactive-Tweak Flaw

`idea.md` §5 identified a critical flaw in naive additive tweaking ($P = Q + hG$ where $h = H(I)$): given _any_ pre-existing public key $P$ and _any_ arbitrary image $I'$, an attacker can retroactively compute $Q' = P - h'G$ and satisfy $P = Q' + h'G$ without ever having generated the key from $I'$.

**VKP v1.0 resolves this using a Taproot-style key-committed tweak (analogous to BIP-341):**

1. **Base Secret Generation**:
   Sample a cryptographically random secret scalar $s \in [1, n-1]$ (derived from 32+ bytes of CSPRNG entropy; in WASM/tests, supplied explicitly by the host via `crypto.getRandomValues` or a test seed).
2. **Base Public Point**:
   $$Q = sG$$
   Let $\text{enc}(Q)$ be the 33-byte SEC1 compressed encoding of $Q$.
3. **Key-Committed Tweak Scalar**:
   Compute $t \in [0, n-1]$ using RFC 9380 `expand_message_xmd` (SHA-256) with:
   - Domain Separation Tag: `DST = "VKP-v1-tweak-P256_XMD:SHA-256"` (29 bytes)
   - Message: `msg = enc(Q) || H_img` (33 + 32 = 65 bytes)
   - Output length: $L = 48$ bytes
   - Integer conversion: $t = \text{OS2IP}(\text{uniform\_bytes}) \bmod n$
   - If $t = 0$, restart key generation with fresh $s$.
4. **Effective Image-Bound Keypair**:
   $$k = (s + t) \bmod n, \qquad P = Q + tG$$
   - If $k = 0$ (or $P = \mathcal{O}$), restart key generation with fresh $s$.
   - Zeroize $s$ immediately after deriving $k$ (only $k$ is needed for signing; $Q$ is public).

#### Why This Prevents Retroactive Image Substitution

Because $\text{enc}(Q)$ is hashed _inside_ $t = \text{HashToScalar}(\text{enc}(Q) \parallel H_{\text{img}})$, an attacker who already holds $(k, P)$ and wants to substitute a new image $I'$ must find a curve point $Q'$ satisfying:
$$Q' + \text{HashToScalar}(\text{enc}(Q') \parallel H_{\text{img}}') \cdot G = P$$
In the Random Oracle Model, this is computationally infeasible (equivalent to solving a discrete-log / random-oracle fixed-point problem). Furthermore, signing the OpenPGP self-certification with $P$ proves knowledge of $k = s + t$, which in the Algebraic Group Model implies knowledge of the base secret $s$ at the time $Q$ was committed to $H_{\text{img}}$.

### 2.4 Verification Tiers

VKP verification is explicitly divided into two transparent tiers so users and applications always know exactly what was verified:

| Tier                                      | Required Inputs                                            | Cryptographic Checks Performed                                                                                                                                                                                                                                                                                                                                                                                                                         |
| :---------------------------------------- | :--------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Tier 1: Full Structural Verification**  | `.vkp` bundle **OR** (OpenPGP cert + original 512×512 PNG) | 1. Strict 512×512 PNG decode & canonical RGBA hash $\to H_{\text{img}}$<br>2. Confirm $H_{\text{img}}$ matches signed `vkp-image-sha256` notation<br>3. Validate $Q, P \in E(\mathbb{F}_p) \setminus \{\mathcal{O}\}$<br>4. Recompute $t = \text{HashToScalar}(\text{enc}(Q) \parallel H_{\text{img}})$ and verify $P = Q + tG$<br>5. Verify OpenPGP v4 self-certification signatures over User ID, User Attribute (JPEG), and VKP notations using $P$ |
| **Tier 2: Certificate-Only Verification** | OpenPGP public cert (`.asc` / `.pgp`) only                 | Performs checks 3, 4, and 5 using the signed `vkp-image-sha256` notation, extracts & displays the embedded JPEG photo, and clearly reports `png_verified = false` (lossless PNG source not supplied)                                                                                                                                                                                                                                                   |

### 2.5 OpenPGP v4 Compatibility Profile (RFC 4880 / RFC 6637 / RFC 9580)

VKP v1.0 emits **OpenPGP Version 4** packets for maximum interoperability with GnuPG 2.4+, Sequoia, and OpenPGP.js.

#### Certificate Packet Sequence

1. **Primary Key Packet** — Tag `6` (Public-Key) or Tag `5` (Secret-Key):
   - Version: `0x04`
   - Creation Time: `u32` big-endian Unix timestamp (explicitly passed by caller for determinism)
   - Public-Key Algorithm: `19` (`0x13`, ECDSA)
   - Curve OID length: `0x08`, Curve OID: `2A 86 48 CE 3D 03 01 07`
   - Public Point MPI: 2-byte bit length `0x02 0x03` (515 bits) + 65-byte SEC1 uncompressed point `0x04 || X || Y`
   - _(Secret-Key Tag `5` only)_:
     - **Unencrypted mode** (when no passphrase): S2K usage `0x00` + MPI of scalar $k$ + 2-octet arithmetic checksum (`sum mod 65536`).
     - **Passphrase-protected mode** (default when passphrase provided): S2K usage `0xFE` + Cipher `0x09` (AES-256) + S2K Type `0x03` (Iterated & Salted) + Hash `0x08` (SHA-256) + 8-byte random salt + 1-byte coded iteration count (e.g., `0xE0` = 16,777,216 bytes) + 16-byte random IV + AES-256-CFB ciphertext of `(MPI(k) || SHA-1(MPI(k)))`.
   - **V4 Fingerprint**: `SHA-1(0x99 || u16_be(pubkey_body_len) || pubkey_body)` (20 bytes; Key ID = last 8 bytes).
2. **User ID Packet** — Tag `13`:
   - UTF-8 identity label (e.g., `Alice Example <alice@example.com>` or `VKP Identity`).
3. **User ID Self-Certification Signature** — Tag `2` (Version `4`, Type `0x13` Positive Certification, Pubkey Algo `19`, Hash Algo `8`):
   - **Hashed Subpackets**:
     - Signature Creation Time (Type `2`)
     - Issuer Fingerprint (Type `33`: `0x04 || 20-byte fingerprint`)
     - Key Flags (Type `27`: `0x03` = Certify + Sign)
     - Primary User ID (Type `25`: `0x01`)
     - Preferred Symmetric Algorithms (Type `11`: AES-256 `9`, AES-128 `7`)
     - Preferred Hash Algorithms (Type `21`: SHA-256 `8`, SHA-512 `10`)
     - Preferred Compression Algorithms (Type `22`: Uncompressed `0`)
     - Features (Type `30`: MDC `0x01`)
     - **VKP Notation Data Subpackets** (Type `20`, **non-critical** so standard OpenPGP clients ignore unknown notations without error, flags `0x80000000` human-readable UTF-8):
       - `vkp-version@cognotik.com` $\to$ `1`
       - `vkp-suite@cognotik.com` $\to$ `p256-sha256`
       - `vkp-base-key@cognotik.com` $\to$ 66-char lowercase hex of compressed $Q$
       - `vkp-image-sha256@cognotik.com` $\to$ 64-char lowercase hex of $H_{\text{img}}$
   - **Unhashed Subpackets**: Issuer Key ID (Type `16`: 8 bytes).
   - **Hash Input** (RFC 4880 §5.2.4): `0x99 || u16_be(pk_len) || pk_body || 0xB4 || u32_be(uid_len) || uid_body || sig_hashed_portion || 0x04 || 0xFF || u32_be(sig_hashed_len)`.
   - **Signature Value**: Two OpenPGP MPIs `(r, s)` from ECDSA P-256/SHA-256.
4. **User Attribute Packet (Photographic ID)** — Tag `17`:
   - Image Attribute Subpacket (Type `1`) with 16-byte v1 header:
     - `10 00` (header length = 16, little-endian)
     - `01` (header version = 1)
     - `01` (encoding = JPEG)
     - `00 * 12` (12 reserved zero bytes)
   - Followed immediately by the deterministic JFIF JPEG bytes.
5. **User Attribute Self-Certification Signature** — Tag `2` (Type `0x13`):
   - Same VKP notation subpackets as above (so the photo binding carries the VKP metadata even if User IDs are stripped).
   - **Hash Input**: `0x99 || u16_be(pk_len) || pk_body || 0xD1 || u32_be(uat_len) || uat_body || sig_hashed_portion || 0x04 || 0xFF || u32_be(sig_hashed_len)`.

#### ASCII Armor & Message Signatures

- Standard RFC 4880 Base64 (64-char line wrapping) + CRC-24 (`=xxxx`) framing for:
  - `PGP PUBLIC KEY BLOCK`
  - `PGP PRIVATE KEY BLOCK`
  - `PGP SIGNATURE` (detached signatures, Type `0x00` binary or `0x01` canonical text)
  - `PGP SIGNED MESSAGE` (cleartext signed messages with dash-escaping)

### 2.6 Canonical Binary `.vkp` Bundle Format

For lossless offline verification without sending two separate files (`.asc` + `.png`), VKP defines a compact, self-contained binary bundle (`.vkp`):

| Offset / Field     | Size       | Encoding        | Description                                            |
| :----------------- | :--------- | :-------------- | :----------------------------------------------------- |
| `magic`            | 4 bytes    | `56 4B 50 00`   | ASCII `"VKP\0"`                                        |
| `version`          | 1 byte     | `u8`            | `0x01`                                                 |
| `suite_id`         | 1 byte     | `u8`            | `0x01` (`vkp-v1-p256-sha256`)                          |
| `flags`            | 2 bytes    | `u16` BE        | Bit 0 (`0x0001`): `HAS_OPENPGP_CERT`                   |
| `base_public_key`  | 33 bytes   | SEC1 compressed | Point $Q$                                              |
| `public_key`       | 33 bytes   | SEC1 compressed | Derived point $P = Q + tG$                             |
| `image_sha256`     | 32 bytes   | Raw bytes       | $H_{\text{img}}$                                       |
| `png_len`          | 4 bytes    | `u32` BE        | Byte length of canonical 512×512 PNG (max 16 MiB)      |
| `png_bytes`        | `png_len`  | Raw PNG         | Lossless 512×512 PNG file                              |
| `cert_len`         | 4 bytes    | `u32` BE        | Byte length of binary OpenPGP public cert (0 if unset) |
| `cert_bytes`       | `cert_len` | OpenPGP packets | Optional binary OpenPGP public certificate             |
| `integrity_sha256` | 32 bytes   | Raw bytes       | SHA-256 over all preceding bytes in the bundle         |

---

## 3. Workspace Layout & Crate Architecture

```text
Tools/tools/img-pgp/
├── Cargo.toml                      # Workspace manifest (edition 2021, resolver = "2")
├── entry.json                      # Cognotik Tools catalog metadata
├── idea.md                         # Original concept notes
├── plan.md                         # This architecture & implementation plan
├── crates/
│   ├── vkp-core/                   # Core library (#![no_std] + alloc; default `std` feature for PNG/JPEG)
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── error.rs            # Structured VkpError enum
│   │       ├── crypto.rs           # P-256 keygen, RFC 9380 hash_to_scalar, RFC 6979 ECDSA sign/verify
│   │       ├── image.rs            # Strict 512×512 PNG canonicalizer, RGBA hashing, deterministic JPEG
│   │       ├── openpgp/
│   │       │   ├── mod.rs
│   │       │   ├── packet.rs       # Old/New packet headers, MPI, subpacket framing
│   │       │   ├── armor.rs        # RFC 4880 Base64 + CRC-24 ASCII armor encode/decode
│   │       │   ├── s2k.rs          # Iterated & Salted S2K (Type 3) + AES-256-CFB + SHA-1 check
│   │       │   ├── cert.rs         # Build & parse VKP Public/Secret certificates + VKP notations
│   │       │   └── sig.rs          # Detached & cleartext message signing/verification
│   │       ├── bundle.rs           # Canonical .vkp binary bundle encoder/decoder
│   │       └── verify.rs           # Tier 1 & Tier 2 VerificationReport engine
│   ├── vkp-cli/                    # Native Rust CLI (`img-pgp`)
│   │   ├── Cargo.toml
│   │   └── src/main.rs
│   ├── vkp-ffi/                    # C-ABI linkable library (`cdylib` + `staticlib`)
│   │   ├── Cargo.toml
│   │   ├── cbindgen.toml
│   │   ├── include/vkp.h           # Generated C header
│   │   ├── src/lib.rs
│   │   └── tests/c_smoke.c         # Automated C link + round-trip smoke test
│   └── vkp-wasm/                   # Zero-dependency wasm32-unknown-unknown cdylib
│       ├── Cargo.toml
│       └── src/lib.rs
├── web/                            # Static ES6 + HTML5 UI (no bundler required)
│   ├── build-wasm.sh               # Builds wasm32-unknown-unknown and copies web/vkp.wasm
│   ├── index.html                  # Semantic single-page studio UI
│   ├── styles.css                  # Responsive dark/light studio theme
│   ├── app.js                      # UI controller (Create, Verify, Sign, Math Explorer tabs)
│   ├── wasm-bridge.js              # Zero-dep ES6 WebAssembly loader & memory bridge
│   └── image-prep.js               # Client-side canvas crop/resize helper to produce 512×512 PNG
├── test-vectors/                   # Deterministic JSON + PNG + .asc + .vkp test vectors
└── scripts/
    └── test-gpg-interop.sh         # Automated GnuPG 2.4+ interoperability test suite
```

### Pure-Rust Dependency Selection (Zero C Dependencies, WASM-Safe)

- **Elliptic Curve & Hashing**: `p256` (with `ecdsa`, `arithmetic`, `pkcs8` disabled to keep minimal), `sha2`, `sha1` (for OpenPGP v4 fingerprint & S2K `0xFE` check), `zeroize` (with `derive`).
- **Symmetric Crypto (S2K)**: `aes`, `cfb-mode`.
- **Image Codecs** _(gated behind `image-codecs` feature, enabled by default on native & `wasm32-unknown-unknown`)_: `png` (pure-Rust PNG decoder/encoder), `jpeg-encoder` (pure-Rust deterministic JFIF encoder).
- **Encoding & CLI**: `base64`, `hex`, `serde` + `serde_json` (for CLI `--json` and WASM structured responses), `clap` (CLI only), `getrandom` (CLI/FFI only; WASM receives entropy from JS `crypto.getRandomValues`).
- **Why hand-roll the minimal OpenPGP v4 packet layer?** A focused RFC 4880/6637 codec for ECDSA P-256 + User ID + User Attribute + Signature + S2K + Armor is ~700–900 lines of clean, auditable, `#![no_std]`-compatible Rust. Compared to pulling in a full general-purpose OpenPGP crate, this avoids megabytes of unused RSA/DSA/ElGamal/compression dependencies, keeps `web/vkp.wasm` small (~200–300 KB), and guarantees deterministic packet output for test vectors.

---

## 4. Detailed Module Design

### 4.1 `vkp-core`

#### `crypto.rs`

- `VkpSeed([u8; 32])` (`ZeroizeOnDrop`): input entropy for deterministic key derivation (via RFC 9380 `expand_message_xmd` with DST `"VKP-v1-seed-P256_XMD:SHA-256"` to guarantee a uniform non-zero scalar $s \in [1, n-1]$).
- `expand_message_xmd_sha256(msg: &[u8], dst: &[u8], len: usize) -> Vec<u8>`: exact RFC 9380 §5.3.1 implementation, verified against RFC 9380 Appendix K test vectors.
- `hash_to_scalar(dst: &[u8], msg: &[u8]) -> Scalar`: runs `expand_message_xmd_sha256(msg, dst, 48)` and reduces 48-byte big-endian integer modulo $n$.
- `derive_keypair(seed: &VkpSeed, image_hash: &[u8; 32]) -> Result<DerivedKeyPair, VkpError>`:
  - Computes $s$, $Q = sG$, $t = \text{hash\_to\_scalar}(\text{DST}, \text{enc}(Q) \parallel H_{\text{img}})$, $k = (s + t) \bmod n$, $P = Q + tG$.
  - Returns `DerivedKeyPair { base_public_key: [u8; 33], public_key: [u8; 33], public_key_uncompressed: [u8; 65], secret_scalar: Zeroizing<[u8; 32]>, image_hash, tweak_scalar: [u8; 32] }`.
- `verify_derivation(q_compressed: &[u8; 33], p_compressed: &[u8; 33], image_hash: &[u8; 32]) -> Result<bool, VkpError>`.
- `ecdsa_sign_digest` / `ecdsa_verify_digest`: RFC 6979 deterministic ECDSA over P-256 returning `(r: [u8; 32], s: [u8; 32])` with low-S normalization where appropriate.

#### `image.rs`

- `CANONICAL_WIDTH: u32 = 512`, `CANONICAL_HEIGHT: u32 = 512`, `CANONICAL_RGBA_LEN: usize = 1_048_576`.
- `MAX_PNG_BYTES: usize = 16 * 1024 * 1024` (hard cap against decompression bombs).
- `decode_canonical_png(png_bytes: &[u8]) -> Result<Vec<u8>, VkpError>`:
  - Parses PNG header first; rejects immediately if `width != 512 || height != 512`.
  - Disables gamma/color transformations (`Transformations::EXPAND | Transformations::STRIP_16` — verifying MSB behavior matches `val >> 8`).
  - Converts Grayscale / RGB / RGBA into exact 1,048,576-byte straight RGBA buffer.
- `hash_canonical_rgba(rgba: &[u8]) -> Result<[u8; 32], VkpError>`: validates length == `1_048_576`, computes `SHA-256("VKP-v1-image" || rgba)`.
- `encode_deterministic_jpeg(rgba: &[u8], quality: u8) -> Result<Vec<u8>, VkpError>`: alpha-flattens over `#FFFFFF` and encodes JFIF baseline JPEG.
- `reencode_canonical_png(rgba: &[u8]) -> Result<Vec<u8>, VkpError>`: writes a clean, metadata-free 512×512 8-bit RGBA PNG (used by `img-pgp canonicalize` and the browser cropper).

#### `openpgp/` & `verify.rs`

- `generate_certificate(params: CertParams) -> Result<GeneratedIdentity, VkpError>`:
  - Takes `png_bytes`, `user_id`, `seed`, `created_at: u32`, optional `passphrase` (+ optional S2K salt/IV for deterministic tests).
  - Returns public armored `.asc`, secret armored `.asc`, binary public cert, `.vkp` bundle bytes, fingerprint hex, `Q` hex, `P` hex, `H_img` hex, and embedded JPEG bytes.
- `verify_certificate(cert_bytes_or_armor: &[u8], optional_png: Option<&[u8]>) -> Result<VerificationReport, VkpError>`:
  - Accepts either ASCII-armored or raw binary OpenPGP certificates.
  - Validates primary key, User ID self-sig, User Attribute (JPEG) self-sig, VKP notations, $P = Q + tG$ derivation equation, and (when `optional_png` is supplied) full pixel-level PNG hash equality.
- `sign_message` / `verify_message`: creates and verifies standard detached (`PGP SIGNATURE`) and cleartext (`PGP SIGNED MESSAGE`) OpenPGP signatures using the VKP secret/public key.

---

### 4.2 `vkp-cli` (`img-pgp`)

Binary name: `img-pgp`. Supports human-readable output by default and `--json` for scripting.

| Subcommand                    | Description & Key Flags                                                                                                                                                                                                                       |
| :---------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `img-pgp keygen`              | Generate a VKP identity from a 512×512 PNG.<br>`--image <file.png> --user-id "Name <email>" [--passphrase-env VAR \| --no-passphrase] [--out-pub pub.asc] [--out-sec sec.asc] [--out-bundle id.vkp] [--seed-hex <64hex>] [--timestamp <u32>]` |
| `img-pgp verify`              | Verify an OpenPGP certificate (with optional PNG for Tier 1) or a `.vkp` bundle.<br>`--cert <pub.asc> [--image <file.png>]` or `--bundle <id.vkp>` `[--json]`                                                                                 |
| `img-pgp inspect`             | Print fingerprint, Key ID, User ID, VKP notations ($Q$, $P$, $H_{\text{img}}$), and extract embedded JPEG (`--extract-jpeg out.jpg`) or PNG from `.vkp` (`--extract-png out.png`).                                                            |
| `img-pgp sign`                | Sign a file or stdin with a VKP secret key.<br>`--sec <sec.asc> [--passphrase-env VAR] [--cleartext \| --detach] [input] [-o output.asc]`                                                                                                     |
| `img-pgp verify-sig`          | Verify a detached or cleartext OpenPGP signature against a VKP public key or `.vkp` bundle (optionally enforcing Tier 1 image verification).<br>`--cert <pub.asc> [--image <file.png>] --sig <msg.asc> [input]`                               |
| `img-pgp bundle` / `unbundle` | Pack `(pub.asc + 512×512 PNG)` into `.vkp` (verifying consistency first) or unpack `.vkp` into `.asc` + `.png`.                                                                                                                               |
| `img-pgp canonicalize`        | Strip metadata and normalize a 512×512 PNG into a minimal 8-bit RGBA PNG, printing its canonical `H_img` digest.                                                                                                                              |
| `img-pgp vectors`             | Emit or verify the canonical VKP v1.0 deterministic test vectors.                                                                                                                                                                             |

---

### 4.3 `vkp-ffi` (C-ABI Library)

- Builds both `cdylib` (`libvkp.so` / `libvkp.dylib` / `vkp.dll`) and `staticlib` (`libvkp.a`).
- Generates `include/vkp.h` via `cbindgen`.
- **Memory & Panic Safety**:
  - Every `extern "C"` entry point wraps execution in `std::panic::catch_unwind` and returns a `VkpStatus` integer code (`VKP_OK = 0`, `VKP_ERR_INVALID_ARG = 1`, `VKP_ERR_INVALID_PNG = 2`, `VKP_ERR_INVALID_CERT = 3`, `VKP_ERR_VERIFY_FAILED = 4`, `VKP_ERR_BAD_PASSPHRASE = 5`, `VKP_ERR_INTERNAL = 99`).
  - Thread-local last-error string retrievable via `const char* vkp_last_error(void)`.
  - Variable-length outputs use an owned `VkpBuffer { uint8_t* ptr; size_t len; }` freed explicitly via `vkp_buffer_free(VkpBuffer buf)` (zeroizing secret buffers via `vkp_buffer_free_secret`).
- **Core C API Surface**:
  - `vkp_image_hash_png(const uint8_t* png_ptr, size_t png_len, uint8_t out_hash[32])`
  - `vkp_derive_verify(const uint8_t q33[33], const uint8_t p33[33], const uint8_t h32[32])`
  - `vkp_keygen(const uint8_t* png_ptr, size_t png_len, const char* user_id, const char* passphrase, const uint8_t* seed32_opt, uint32_t timestamp, VkpBuffer* out_pub_asc, VkpBuffer* out_sec_asc, VkpBuffer* out_bundle)`
  - `vkp_verify_cert(const uint8_t* cert_ptr, size_t cert_len, const uint8_t* png_ptr_opt, size_t png_len, VkpBuffer* out_json_report)`
  - `vkp_verify_bundle(const uint8_t* bundle_ptr, size_t bundle_len, VkpBuffer* out_json_report)`
  - `vkp_sign_detached(const uint8_t* sec_ptr, size_t sec_len, const char* passphrase, const uint8_t* msg_ptr, size_t msg_len, uint32_t timestamp, VkpBuffer* out_sig_asc)`
  - `vkp_verify_detached(const uint8_t* cert_ptr, size_t cert_len, const uint8_t* msg_ptr, size_t msg_len, const uint8_t* sig_ptr, size_t sig_len)`

---

### 4.4 `vkp-wasm` (Zero-Dependency WebAssembly)

Follows the exact zero-bundler pattern used by `entropy-codec-wasm`:

- Compiled via `cargo build --release --target wasm32-unknown-unknown -p vkp-wasm` and copied to `web/vkp.wasm` by `web/build-wasm.sh`.
- **No `wasm-bindgen`**, **no JS glue build step**: `web/wasm-bridge.js` loads `vkp.wasm` directly with `WebAssembly.instantiateStreaming` (with `arrayBuffer` fallback).
- **Linear Memory ABI**:
  - `vkp_wasm_alloc(len: usize) -> *mut u8` / `vkp_wasm_dealloc(ptr: *mut u8, len: usize)`
  - `vkp_wasm_result_ptr() -> *const u8` / `vkp_wasm_result_len() -> usize`
  - `vkp_wasm_error_ptr() -> *const u8` / `vkp_wasm_error_len() -> usize`
  - `vkp_wasm_clear_result()` (zeroizes result buffer—especially after secret key export!)
  - Operations return `0` on success, non-zero on error, placing JSON or binary output in the result buffer:
    - `vkp_wasm_hash_png(png_ptr, png_len)`
    - `vkp_wasm_keygen(png_ptr, png_len, uid_ptr, uid_len, pass_ptr, pass_len, seed_ptr, salt_ptr, iv_ptr, timestamp)` (JS supplies 32-byte seed, 8-byte S2K salt, and 16-byte IV from `crypto.getRandomValues`)
    - `vkp_wasm_verify_cert(cert_ptr, cert_len, png_ptr, png_len)` (`png_len == 0` for Tier 2)
    - `vkp_wasm_verify_bundle(bundle_ptr, bundle_len)`
    - `vkp_wasm_sign(sec_ptr, sec_len, pass_ptr, pass_len, msg_ptr, msg_len, timestamp, cleartext_flag)`
    - `vkp_wasm_verify_sig(cert_ptr, cert_len, msg_ptr, msg_len, sig_ptr, sig_len)`
    - `vkp_wasm_canonicalize_rgba(rgba_ptr, rgba_len)` (encodes 512×512 RGBA from HTML5 Canvas into a canonical metadata-free PNG)

---

### 4.5 Static ES6 + HTML5 UI (`web/`)

A self-contained, offline-capable, zero-dependency ES6 web application (compatible with `Tools/` linting: ESLint, Stylelint, HTMLHint, Prettier):

1. **Tab 1 — Create Identity (`Keygen`)**:
   - Drag-and-drop image zone accepting any PNG/JPEG/WebP.
   - If the dropped file is already a valid 512×512 PNG, uses its exact bytes directly (with a badge: `Exact 512×512 PNG`).
   - Otherwise, opens an inline **512×512 Square Crop & Zoom Canvas** (`image-prep.js`) that renders 512×512 RGBA and encodes a canonical PNG via WASM (`vkp_wasm_canonicalize_rgba`).
   - Inputs: User ID (`Name <email>`), optional passphrase (with strength indicator), optional advanced deterministic seed toggle (for reproducible demos/testing).
   - Live cryptographic pipeline readout showing `H_img`, `Q`, `t`, `P = Q + tG`, and OpenPGP v4 Fingerprint.
   - One-click downloads & copy buttons for: Public Key (`.asc`), Secret Key (`.asc`), Canonical Image (`512x512.png`), and Self-Contained Bundle (`.vkp`), plus a `gpg --import` quick-command snippet.
2. **Tab 2 — Verify & Inspect**:
   - Drop a `.vkp` bundle, or an OpenPGP `.asc`/`.pgp` public certificate (with an optional second drop zone for the lossless 512×512 PNG).
   - Displays a visual identity card with the embedded photo, User ID, Fingerprint, Key ID, and a clear **Tier 1 (Full PNG Verified)** vs **Tier 2 (Certificate Verified — PNG Not Supplied)** status banner.
   - Expandable mathematical verification checklist showing every check (`PNG 512×512`, `H_img match`, `P == Q + tG`, `User ID self-sig`, `Photo Attribute self-sig`).
3. **Tab 3 — Sign & Verify Messages**:
   - **Sign**: Load a VKP secret `.asc` (or use the key just generated in-session), enter passphrase if encrypted, type or drop a message, produce a standard OpenPGP Cleartext Signed Message or Detached Signature.
   - **Verify**: Load a VKP public `.asc` or `.vkp` bundle + signed message/detached signature; renders a green/red verification banner alongside the signer's verified visual identity image.
4. **Tab 4 — Protocol & Math Explorer**:
   - Interactive avalanche demonstration: flip 1 least-significant bit of a single pixel in the 512×512 image and watch `H_img`, `t`, `P`, and the OpenPGP Fingerprint change completely while the image looks visually identical.
   - Visual explanation of the Taproot-style key-committed tweak ($P = Q + H(Q \parallel H_{\text{img}})G$) vs naive tweaking.

---

## 5. Security Considerations & Threat Model

1. **Retroactive Image Substitution**: Defeated by hashing $\text{enc}(Q)$ into the tweak scalar $t = \text{HashToScalar}(\text{enc}(Q) \parallel H_{\text{img}})$.
2. **Modular Reduction Bias**: Defeated by RFC 9380 `expand_message_xmd` with $L = 48$ bytes ($> 128$-bit bias security margin for P-256).
3. **Nonce Reuse in ECDSA**: Eliminated by RFC 6979 deterministic nonces.
4. **Secret Key Hygiene**:
   - Base scalar $s$ and effective scalar $k$ wrapped in `Zeroizing<T>` and scrubbed immediately after use.
   - In WASM, `vkp_wasm_clear_result()` wipes the shared result buffer immediately after JS copies out a secret key.
   - Browser UI never persists secret keys to `localStorage` or `IndexedDB`; keys live strictly in ephemeral JS memory until downloaded.
5. **Untrusted Image / Packet Parsing**:
   - PNG dimensions validated from `IHDR` prior to allocating the 1 MiB RGBA buffer; hard 16 MiB input cap.
   - OpenPGP & `.vkp` parsers strictly bounds-checked with zero `unsafe` code in `vkp-core`.
   - Constant-time scalar arithmetic delegated to RustCrypto `p256`.
6. **Explicit Non-Goals**:
   - VKP does **not** prove biometric identity or image ownership/copyright—anyone can generate a new identity from the same public image (yielding a different $Q$ and $P$).
   - Trust in a public key (Web of Trust, TOFU, key transparency, out-of-band fingerprint check) remains the responsibility of the surrounding application.

---

## 6. Phased Implementation Roadmap

### Phase 1: Workspace Scaffolding, Crypto & Image Canonicalization

- Initialize Cargo workspace (`vkp-core`, `vkp-cli`, `vkp-ffi`, `vkp-wasm`) in `Tools/tools/img-pgp/`.
- Implement RFC 9380 `expand_message_xmd` (SHA-256) and verify against RFC 9380 Appendix K vectors.
- Implement P-256 Taproot-style key derivation (`derive_keypair`, `verify_derivation`) and RFC 6979 ECDSA sign/verify.
- Implement strict 512×512 PNG canonicalizer (`decode_canonical_png`), `hash_canonical_rgba`, and deterministic JFIF JPEG encoder.
- Unit & `proptest` tests: 1-bit pixel flip avalanche, metadata-stripping invariance (re-saving PNG with different compression/EXIF yields identical `H_img`), non-512×512 rejection.

### Phase 2: OpenPGP v4 Codec, `.vkp` Bundles & GnuPG Interoperability

- Implement OpenPGP v4 packet framing, MPI encoding, CRC-24 ASCII armor, and v4 fingerprint computation.
- Implement S2K Type 3 (Iterated & Salted SHA-256) + AES-256-CFB + SHA-1 integrity check for passphrase-protected secret keys.
- Implement User ID (Tag 13), Photographic User Attribute (Tag 17), VKP Notation Data (Type 20), and self-certification signatures (Type `0x13`).
- Implement detached & cleartext message signing/verification and the `.vkp` binary bundle codec.
- Write `scripts/test-gpg-interop.sh` and verify round-trip interoperability against local `gpg` 2.4.4:
  - `gpg --import pub.asc` and `gpg --import sec.asc` succeed with zero warnings.
  - `gpg --list-keys --list-options show-photos` / `--list-packets` recognizes the ECDSA `nistp256` key, JPEG photo attribute, and all 4 `vkp-*@cognotik.com` notations.
  - Signatures created by `vkp-core` pass `gpg --verify`.
  - Signatures created by `gpg --detach-sign` (using an imported VKP secret key) pass `vkp-core` verification.
- Freeze and commit deterministic test vectors in `test-vectors/`.

### Phase 3: Rust CLI (`vkp-cli` / `img-pgp`)

- Build `img-pgp` CLI with `clap` implementing `keygen`, `verify`, `inspect`, `sign`, `verify-sig`, `bundle`, `unbundle`, `canonicalize`, and `vectors`.
- Add integration tests covering stdin/stdout piping, `--json` output schema, passphrase env handling, and error exit codes.

### Phase 4: C-ABI Library (`vkp-ffi`)

- Implement `vkp-ffi` (`cdylib` + `staticlib`) with panic-safe `extern "C"` wrappers and `vkp_buffer_free` / `vkp_buffer_free_secret`.
- Configure `cbindgen.toml` and generate `include/vkp.h`.
- Write and run `tests/c_smoke.c` compiling against `vkp.h` and `libvkp.a` / `libvkp.so` to verify keygen, Tier 1 & Tier 2 verification, and detached sign/verify from C.

### Phase 5: Zero-Dependency WASM Build (`vkp-wasm`)

- Implement `vkp-wasm` linear-memory exports and `web/build-wasm.sh`.
- Verify `cargo build --release --target wasm32-unknown-unknown -p vkp-wasm` produces a clean, self-contained `web/vkp.wasm` under the size budget (< 400 KB raw).
- Implement `web/wasm-bridge.js` and verify all WASM exports against the Phase 2 test vectors in Node.js / browser.

### Phase 6: Static ES6 + HTML5 UI & Catalog Integration

- Build `web/index.html`, `web/styles.css`, `web/app.js`, and `web/image-prep.js` covering all 4 studio tabs (Create Identity, Verify & Inspect, Sign & Verify, Protocol Explorer).
- Add `Tools/tools/img-pgp/entry.json` and `logo.svg` matching the `Tools/` catalog conventions.
- Run workspace lint/format checks (`cargo clippy`, `cargo test`, `eslint`, `stylelint`, `htmlhint`, `prettier`) and browser E2E verification.

---

## 7. Verification & Quality Matrix

| Layer                         | Verification Method                                                          | Target Criteria                                                                                            |
| :---------------------------- | :--------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------- |
| **Crypto & Canonicalization** | `cargo test` + `proptest` + RFC 9380 vectors                                 | 100% deterministic derivation; 1-bit pixel flip alters $H_{\text{img}}$, $t$, $P$; PNG metadata invariance |
| **OpenPGP Interop**           | `scripts/test-gpg-interop.sh` against GnuPG 2.4+                             | `gpg --import` (pub & sec), `--list-packets`, and bidirectional `--verify` pass cleanly                    |
| **CLI**                       | Rust integration tests (`assert_cmd`)                                        | All subcommands, exit codes, and `--json` outputs verified                                                 |
| **C FFI**                     | `cc tests/c_smoke.c` linked to `libvkp`                                      | Clean compilation with `-Wall -Wextra -Werror`, zero leaks, round-trip pass                                |
| **WASM**                      | `wasm32-unknown-unknown` release build + Node/browser test                   | Zero external JS dependencies; matches native test vectors byte-for-byte                                   |
| **Web UI**                    | Static server + lint (`eslint`/`stylelint`/`htmlhint`) + browser walkthrough | Full Create $\to$ Verify $\to$ Sign $\to$ Verify flow works offline                                        |

---

## 8. Future Extensions (Post-v1.0)

- **ECDH P-256 Encryption Subkey**: Derive an optional encryption subkey bound under the primary VKP key (Tag 14 / Tag 7, Algorithm ID `18`) so VKP identities also support standard OpenPGP message encryption (`gpg --encrypt`).
- **OpenPGP v6 (RFC 9580)**: Add an opt-in `--pgp-version 6` output profile once GnuPG and major email clients reach broad v6 adoption.
- **Additional Suites**: Extensible suite registry (`0x02` = `secp256k1-sha256`, etc.) via the `vkp-suite@cognotik.com` notation and `.vkp` `suite_id` header byte.
