# Visual Key Protocol (`img-pgp`) — Onboarding Guide (Humans & AI Agents)

Fast orientation for developers and AI coding agents working in `Tools/tools/img-pgp/`.

---

## 1. What This Repository Is

`img-pgp` implements **Visual Key Protocol (VKP v1.0)**: OpenPGP v4-compatible NIST P-256 cryptographic identities mathematically bound to immutable 512×512 PNG images via a Taproot-style key-committed tweak:

```text
H_img = SHA-256("VKP-v1-image" || RGBA_512x512)
Q     = s * G
t     = HashToScalar_P256("VKP-v1-tweak-P256_XMD:SHA-256", enc(Q) || H_img)
k     = (s + t) mod n
P     = Q + t * G
```

## 2. Key Files & Entry Points

| Path                                             | Role                                                                              |
| :----------------------------------------------- | :-------------------------------------------------------------------------------- |
| `crates/vkp-core/src/crypto.rs`                  | RFC 9380 `expand_message_xmd`, P-256 key derivation, RFC 6979 ECDSA               |
| `crates/vkp-core/src/image.rs`                   | Strict 512×512 PNG canonicalizer, RGBA hashing, deterministic JPEG                |
| `crates/vkp-core/src/openpgp/`                   | Hand-rolled `#![no_std]` OpenPGP v4 packet, armor, S2K, cert, and signature codec |
| `crates/vkp-core/src/bundle.rs`                  | Canonical `.vkp` binary bundle codec                                              |
| `crates/vkp-core/src/verify.rs`                  | Tier 1 (`tier1_full_png`) and Tier 2 (`tier2_cert_only`) verification engine      |
| `crates/vkp-cli/src/main.rs`                     | `img-pgp` CLI binary (`clap`)                                                     |
| `crates/vkp-ffi/src/lib.rs` & `include/vkp.h`    | Panic-safe C-ABI library                                                          |
| `crates/vkp-wasm/src/lib.rs`                     | Zero-dependency `wasm32-unknown-unknown` linear-memory ABI                        |
| `web/wasm-bridge.js` & `web/vkp-lib.mjs`         | Low-level WASM bridge & typed ESM library wrapper (`web/vkp-lib.d.ts`)            |
| `web/index.html`, `web/app.js`, `web/embed.html` | Offline Studio PWA and chromeless iframe embed                                    |
| `theme.themecad.js`                              | ThemeCAD OKLab palette (generates `web/themes.css` + `web/theme-manifest.js`)     |
| `test-vectors/vector1.*`                         | Frozen deterministic VKP v1.0 test vectors                                        |
| `scripts/check.mjs`                              | Fail-at-end local & CI quality gate                                               |

## 3. Essential Commands

```bash
# Run the full local quality gate (fmt, clippy, cargo test, no_std, WASM parity, ThemeCAD)
node scripts/check.mjs

# Run Rust tests only
cargo test --workspace

# Verify #![no_std] core library compiles cleanly
cargo check -p vkp-core --no-default-features

# Rebuild web/vkp.wasm and verify byte-for-byte parity with native test vectors
./web/build-wasm.sh
node scripts/test-wasm.mjs

# Bidirectional GnuPG 2.4+ interoperability test (requires gpg installed)
./scripts/test-gpg-interop.sh

# Regenerate ThemeCAD CSS tokens (from repo root)
node ../../.themecad/themecad.mjs solve theme.themecad.js --strict --json
```

## 4. Invariants Never to Break

1. **Zero `unsafe` in `vkp-core`** and keep `--no-default-features` (`#![no_std]` + `alloc`) green.
2. **Test-vector determinism**: `test-vectors/vector1.json` and `node scripts/test-wasm.mjs` must match native output byte-for-byte.
3. **Never persist secrets in browser storage** and never log passphrases, seeds, or secret keys.
4. **Never hand-edit `web/themes.css` or `web/theme-manifest.js`** — always regenerate from `theme.themecad.js`.

## 5. Further Documentation

- [Domain Model & Math](model.md)
- [File & Wire Formats](format.md)
- [CLI Reference](cli.md)
- [Embedding Guide](embedding.md)
- [Architecture](architecture.md)
- [Security & Threat Model](security.md)
