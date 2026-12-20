# Visual Key Protocol (VKP v1.0) — Domain Model & Cryptography

This document describes the mathematical model, formal invariants, and design trade-offs of **Visual Key Protocol (VKP v1.0)** independent of any specific programming language or UI.

---

## 1. Core Concept

Traditional OpenPGP photographic User Attributes (Tag 17) are optional metadata attached to a pre-existing key via a self-signature. Nothing stops a key holder from attaching any image later or swapping photos without changing the key's fingerprint.

VKP makes a canonical **512×512 PNG image** a **mandatory mathematical input** to key derivation while emitting **100% standard OpenPGP v4 ECDSA NIST P-256** certificates.

```mermaid
flowchart LR
  PNG["512×512 PNG"] --> Decode["Canonical RGBA Decode (1,048,576 B)"]
  Decode --> Hash["SHA-256('VKP-v1-image' || RGBA)"]
  Hash --> Himg["H_img (32 B)"]
  Seed["32-byte Seed"] --> Base["s = HashToScalar(seed), Q = sG"]
  Base --> Tweak["t = HashToScalar(enc(Q) || H_img)"]
  Himg --> Tweak
  Tweak --> Derive["k = (s + t) mod n, P = Q + tG"]
  Derive --> PGP["OpenPGP v4 Cert + .vkp Bundle"]
```

---

## 2. Cryptographic Suite (`vkp-v1-p256-sha256`)

| Parameter                  | Specification                                                                                       |
| :------------------------- | :-------------------------------------------------------------------------------------------------- |
| **Suite ID**               | String `"p256-sha256"`, binary byte `0x01`                                                          |
| **Elliptic Curve**         | NIST P-256 (`secp256r1`), prime order $n$, generator $G$                                            |
| **Curve OID**              | `1.2.840.10045.3.1.7` (OpenPGP wire bytes: `2A 86 48 CE 3D 03 01 07`)                               |
| **Hash Function**          | SHA-256 (OpenPGP Hash Algorithm ID `8`)                                                             |
| **Signature Scheme**       | ECDSA over P-256 with SHA-256 (OpenPGP Public-Key Algorithm ID `19`), RFC 6979 deterministic nonces |
| **Hash-to-Scalar**         | RFC 9380 `expand_message_xmd` (SHA-256, $L = 48$ bytes) reduced modulo $n$                          |
| **VKP Point Encoding**     | SEC1 compressed (33 bytes: `0x02`/`0x03                                                             |     | X`) |
| **OpenPGP Point Encoding** | SEC1 uncompressed (65 bytes: `0x04                                                                  |     | X   |     | Y`) wrapped as an OpenPGP MPI |

### Why NIST P-256 Instead of Ed25519?

OpenPGP Ed25519 secret keys store a 32-byte _seed_ that is expanded via SHA-512 and clamped before scalar multiplication (RFC 8032). Because of that seed-expansion step, additive scalar tweaking $k = (s + t) \bmod n$ cannot be represented as a standard Ed25519 seed. ECDSA NIST P-256 secret keys store raw scalars in $[1, n - 1]$, allowing additive tweaking to produce a completely standard OpenPGP v4 key compatible with GnuPG 2.4+, Sequoia, and OpenPGP.js.

---

## 3. Image Canonicalization & Hashing

A valid VKP source image MUST satisfy these invariants:

1. **Container & Dimensions**: Valid PNG (`89 50 4E 47 0D 0A 1A 0A`) whose `IHDR` width and height are both `512`. Non-512×512 PNGs are rejected immediately (never silently resized during verification).
2. **Deterministic Straight RGBA Decoding**:
   - All standard PNG color types (Grayscale, Truecolor, Indexed, Grayscale+Alpha, Truecolor+Alpha) and bit depths (1, 2, 4, 8, 16; interlaced or non-interlaced) normalize deterministically to 8-bit straight (non-premultiplied) RGBA.
   - Bit depths `< 8` expand via bit replication `(v * 255) / ((1 << depth) - 1)`; bit depth `16` truncates to MSB (`u16 >> 8`).
   - All ancillary chunks (`gAMA`, `cHRM`, `sRGB`, `iCCP`, `pHYs`, `tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`) and zlib compression/filter choices are ignored so identical pixels hash identically across every OS, CPU, and browser.
3. **Canonical Buffer**: Exactly $512 \times 512 \times 4 = 1{,}048{,}576$ bytes in row-major order (`R, G, B, A`).
4. **Image Digest**:
   $$H_{\text{img}} = \text{SHA-256}\bigl(\texttt{"VKP-v1-image"} \parallel \text{RGBA}(I)\bigr)$$
   where `"VKP-v1-image"` is the 12-byte ASCII domain prefix.

### Deterministic OpenPGP JPEG Photo

To populate the OpenPGP User Attribute packet (Tag 17, JPEG) deterministically from canonical RGBA:

1. Flatten alpha over opaque white (`#FFFFFF`) using exact integer rounding:
   $$c_{\text{rgb}} = \left\lfloor \frac{c \cdot \alpha + 255 \cdot (255 - \alpha) + 127}{255} \right\rfloor$$
2. Encode as baseline JFIF JPEG (`4:2:0` chroma subsampling, quality `85`, no EXIF/COM/ICC markers).

---

## 4. Taproot-Style Key-Committed Derivation

Naive additive tweaking ($P = Q + H(I) \cdot G$) is vulnerable to **retroactive image substitution**: given any existing public key $P$ and any new image $I'$, an attacker can compute $Q' = P - H(I') \cdot G$ after the fact.

VKP v1.0 prevents this using a Taproot-style (BIP-341) key-committed tweak:

1. **Base Scalar**: Derive uniform non-zero $s \in [1, n - 1]$ from 32 bytes of CSPRNG entropy via RFC 9380 `expand_message_xmd` (SHA-256, `DST = "VKP-v1-seed-P256_XMD:SHA-256"`, $L = 48$).
2. **Base Public Key**: $Q = sG$, encoded as 33-byte SEC1 compressed $\text{enc}(Q)$.
3. **Key-Committed Tweak**:
   $$t = \text{HashToScalar}_{\text{P256}}\bigl(\text{DST}_{\text{tweak}},\ \text{enc}(Q) \parallel H_{\text{img}}\bigr)$$
   with `DST_tweak = "VKP-v1-tweak-P256_XMD:SHA-256"` (29 bytes) and $L = 48$ bytes (eliminating modular bias to $< 2^{-128}$). If $t = 0$, restart with fresh entropy.
4. **Effective Image-Bound Keypair**:
   $$k = (s + t) \bmod n, \qquad P = Q + tG$$
   If $k = 0$ or $P = \mathcal{O}$, restart with fresh entropy. Zeroize $s$ immediately; only $k$ is required for signing.

Because $\text{enc}(Q)$ is hashed _inside_ $t$, substituting a new image $I'$ for an existing $P$ requires finding $Q'$ such that $Q' + \text{HashToScalar}(\text{enc}(Q') \parallel H_{\text{img}}') \cdot G = P$, which is infeasible in the Random Oracle Model.

---

## 5. Verification Tiers & Invariants

| Tier       | Identifier        | Inputs                                      | Verified Invariants                                                                                                                                                                                              |
| :--------- | :---------------- | :------------------------------------------ | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Tier 1** | `tier1_full_png`  | `.vkp` bundle **or** `(cert + 512×512 PNG)` | Strict 512×512 PNG decode; $H_{\text{img}}$ matches signed `vkp-image-sha256` notation; $Q, P \in E(\mathbb{F}_p) \setminus \{\mathcal{O}\}$; $P = Q + tG$; valid OpenPGP v4 User ID & Photo self-certifications |
| **Tier 2** | `tier2_cert_only` | OpenPGP public cert (`.asc` / `.pgp`) only  | All curve, tweak ($P = Q + tG$), notation, and OpenPGP self-certification checks pass; embedded JPEG photo extracted; explicitly reports `png_verified = false`                                                  |

## 6. Complexity Bounds

- **Canonical PNG decode & SHA-256**: $O(N)$ over $N = 1{,}048{,}576$ bytes (fixed 512×512 image, bounded to $\le 16\text{ MiB}$ compressed input).
- **Key derivation & verification**: Constant-time $O(1)$ P-256 scalar multiplications (1 for keygen, 2 for derivation check, 2 ECDSA verifications for self-certifications).
