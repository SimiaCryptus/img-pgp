# Visual Key Protocol (`img-pgp`) — Security & Threat Model

This document summarizes the security properties, mitigations, secret-handling rules, and explicit non-goals of **Visual Key Protocol (VKP v1.0)**.

---

## 1. Cryptographic Guarantees & Mitigations

| Threat                                                                                                       | Mitigation in VKP v1.0                                                                                                                                                                                                                   |
| :----------------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Retroactive image substitution** (attaching a new image $I'$ to an existing key $P$ via $Q' = P - H(I')G$) | **Taproot-style key-committed tweak**: $\text{enc}(Q)$ is hashed directly into $t = \text{HashToScalar}(\text{enc}(Q) \parallel H_{\text{img}})$. Substituting $I'$ requires solving a discrete-log / random-oracle fixed-point problem. |
| **Modular reduction bias in scalar derivation**                                                              | **RFC 9380 `expand_message_xmd` (SHA-256)** with $L = 48$ output bytes reduced modulo $n$ ($> 128$-bit bias margin for NIST P-256).                                                                                                      |
| **ECDSA nonce reuse / biased nonces**                                                                        | **RFC 6979** deterministic ECDSA nonces over SHA-256.                                                                                                                                                                                    |
| **Cross-platform image decoding drift**                                                                      | Strict 512×512 straight 8-bit RGBA canonicalization ignoring all ancillary PNG chunks (`gAMA`, `iCCP`, `sRGB`, `EXIF`, `tEXt`, compression/filter choices).                                                                              |
| **PNG decompression bombs & malformed packets**                                                              | PNG `IHDR` dimensions (`512×512`) are checked _before_ allocating the 1 MiB RGBA buffer; hard `16 MiB` PNG size cap; `.vkp` SHA-256 integrity check verified before parsing; zero `unsafe` code in `vkp-core`.                           |
| **Timing side channels**                                                                                     | Constant-time P-256 scalar arithmetic delegated to RustCrypto `p256`.                                                                                                                                                                    |

---

## 2. Secret Key & Passphrase Hygiene

1. **In-Memory Zeroization (`vkp-core` & `vkp-ffi`)**:
   - `VkpSeed`, base scalar $s$, effective secret scalar $k$, and armored secret key buffers are wrapped in `zeroize::Zeroizing<T>` and scrubbed immediately when dropped.
   - `vkp-ffi` exposes `vkp_buffer_free_secret(VkpBuffer)` to wipe secret buffers before deallocation.
2. **WebAssembly Linear Memory (`vkp-wasm` & `web/`)**:
   - `vkp_wasm_dealloc` zeroizes freed input buffers defensively.
   - `vkp_wasm_clear_result()` wipes the shared result buffer immediately after `wasm-bridge.js` copies out a generated secret key.
   - The Studio UI **never** persists secret keys, seeds, or passphrases to `localStorage`, `sessionStorage`, or `IndexedDB`.
3. **Structured Logger Redaction (`web/logger.js`)**:
   - Keys matching `token|secret|password|passphrase|passwd|seed|private|authorization|api[-_]?key|cookie|credential` are automatically replaced with `'[REDACTED]'` before entering the ring buffer or Diagnostics export.
4. **Passphrase Encryption (OpenPGP S2K)**:
   - When a passphrase is supplied, secret keys are encrypted using OpenPGP S2K usage `0xFE`, Cipher `0x09` (AES-256-CFB), S2K Type `0x03` (Iterated & Salted SHA-256, 8-byte CSPRNG salt, coded count `0xE0` = 16,777,216 bytes), 16-byte CSPRNG IV, and SHA-1 integrity check.

---

## 3. Browser & PWA Security

- **100% Client-Side Execution**: No images, keys, messages, or passphrases are ever transmitted over the network.
- **No External Runtime Dependencies**: Zero CDN scripts, zero telemetry, zero analytics.
- **Iframe Isolation**: When loaded inside an iframe (`web/embed.html` or embedded Studio), Service Worker registration is skipped automatically.

---

## 4. Explicit Non-Goals

- **Not Biometric or Copyright Proof**: VKP proves that a specific keypair was generated from a specific 512×512 PNG. Anyone who possesses the same public image can derive a _different_ VKP keypair (with a different $Q$, $P$, and fingerprint).
- **Trust Distribution**: Establishing initial trust in a fingerprint (Web of Trust, TOFU, key transparency, out-of-band verification) remains the responsibility of the surrounding application.
- **Encryption Subkeys (v1.0)**: VKP v1.0 focuses on identity certification and signing (ECDSA P-256). ECDH P-256 encryption subkeys are planned for a future extension.
