# Visual Key Protocol (`img-pgp`)

**Turn any 512×512 PNG image into a mathematically bound, OpenPGP-compatible cryptographic identity — right in your browser.**

Visual Key Protocol (VKP) lets you create, verify, and sign with standard OpenPGP keys whose public key is mathematically derived from an exact 512×512 image. Unlike traditional PGP photo IDs — which are just optional attachments you can swap out later — a VKP key is cryptographically fused to its pixels. Changing even a single bit of a single pixel produces a completely different key and fingerprint.

[Launch Visual Key Protocol Studio ↗](https://img-pgp.cognotik.com/) · [All Cognotik Tools ↗](https://tools.cognotik.com)

---

## Why Bind a Key to an Image?

Humans are terrible at comparing 40-character hexadecimal fingerprints, but we recognize faces, emblems, and artwork at a glance. Standard OpenPGP lets you attach a JPEG photo to a key, yet that attachment is merely metadata — it does not participate in creating the key itself.

Visual Key Protocol makes the image a **mandatory mathematical ingredient** of the identity:

1. **Canonical Pixel Fingerprint**: Every pixel of your 512×512 PNG is decoded into an exact, metadata-free RGBA grid and hashed with SHA-256. Re-saving the same pixels with different compression or stripping EXIF tags produces the exact same image digest, while altering even one subtle shade changes it completely.
2. **Taproot-Style Key Commitment**: Your fresh random NIST P-256 base key is combined with the image digest using a key-committed elliptic-curve tweak. Because the base public key itself is hashed into the tweak, nobody can take an existing key and retroactively claim it belonged to a different picture.
3. **100% Standard OpenPGP Output**: The resulting derived key is a completely standard ECDSA NIST P-256 OpenPGP v4 key with an embedded photographic User Attribute and signed VKP verification notations. GnuPG (`gpg` 2.4+), Sequoia, and OpenPGP.js import and verify it out of the box.

---

## Studio Walkthrough

Open [img-pgp.cognotik.com](https://img-pgp.cognotik.com/) to use all four workspaces offline in your browser:

### 1. Create Identity

- **Drop any image** (PNG, JPEG, or WebP) or click **Generate Synthetic 512×512 PNG** to try it immediately.
- Exact 512×512 PNGs are used verbatim; any other size opens the interactive **512×512 square crop & zoom tool** so you can frame your portrait or emblem cleanly.
- Enter your **OpenPGP User ID** (for example, `Alice Example <alice@example.com>`) and an optional **passphrase** (protected with standard OpenPGP AES-256 S2K encryption).
- Inspect the live mathematical derivation (`H_img`, base key `Q`, tweak `t`, derived public key `P`, and 40-character OpenPGP fingerprint) and download:
  - **Public Key (`.asc`)** — shareable anywhere OpenPGP keys are accepted.
  - **Secret Key (`.asc`)** — keep private; importable directly into GnuPG.
  - **Canonical Image (`512x512.png`)** — the exact lossless pixels bound to your key.
  - **Self-Contained Bundle (`.vkp`)** — packages the lossless PNG and public certificate into one tamper-evident file.

### 2. Verify & Inspect

- Drop a **`.vkp` bundle** or an **OpenPGP `.asc` / `.pgp` certificate** (with an optional lossless 512×512 PNG).
- VKP reports two transparent verification levels so you always know exactly what was proven:
  - **Tier 1 (Full 512×512 PNG Verified)**: Every pixel of the lossless PNG was re-hashed, matched against the signed notation, checked against the elliptic-curve derivation equation, and confirmed against all OpenPGP self-signatures.
  - **Tier 2 (Certificate Verified — PNG Not Supplied)**: The OpenPGP self-signatures, embedded JPEG preview, and elliptic-curve key-binding math all check out, while clearly noting that the original lossless PNG was not provided.

### 3. Sign & Verify Messages

- Sign text as an **OpenPGP Cleartext Signed Message** or a **Detached Signature** using your newly generated identity or any imported VKP secret key.
- Verify signed messages against a `.vkp` bundle or public `.asc` certificate and see the signer's verified visual identity image right alongside the signature status.

### 4. Protocol & Math Explorer

- Click **Run 1-Bit Pixel Flip Demo** to watch the cryptographic avalanche effect live: two visually indistinguishable 512×512 images that differ by a single least-significant color bit in pixel `(0, 0)` produce completely different digests, tweaks, public keys, and OpenPGP fingerprints.

---

## GnuPG Interoperability

Because VKP emits standard OpenPGP v4 ECDSA NIST P-256 certificates, your visual keys work seamlessly with existing PGP tooling:

- Import your public or secret `.asc` file directly into **GnuPG 2.4+**.
- View the embedded photographic ID in standard PGP key managers.
- Verify signatures created in the Studio using GnuPG — and verify signatures created by GnuPG inside the Studio.

---

## Privacy & Local-First Guarantees

- **100% Local Execution**: All image decoding, SHA-256 hashing, NIST P-256 key derivation, and OpenPGP signing happen strictly inside your browser via a self-contained WebAssembly module (`vkp.wasm`).
- **Zero Uploads, Zero Tracking**: Your images, passphrases, and secret keys never leave your device.
- **No Persistent Secret Storage**: Secret keys live only in ephemeral memory until you download them and are wiped from WebAssembly linear memory immediately after export.
- **Works Offline (PWA)**: Install the Studio as a Progressive Web App to create identities, inspect bundles, and sign messages even on an air-gapped machine.

---

## Links & Further Reading

- **Live Web Studio**: [https://img-pgp.cognotik.com/](https://img-pgp.cognotik.com/)
- **Cognotik Tools Portal**: [https://tools.cognotik.com](https://tools.cognotik.com)
- **Source & Technical Documentation**: [GitHub Repository](https://github.com/SimiaCryptus/img-pgp) (includes the native `img-pgp` CLI, C-ABI library, and formal protocol specifications)
