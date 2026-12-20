# Visual Key Protocol (`img-pgp`) — Architecture

`img-pgp` is organized as a single four-crate Rust workspace paired with a zero-bundler static ES6 + WebAssembly Studio PWA.

```mermaid
flowchart TB
  subgraph Rust["Rust Workspace (Cargo.toml)"]
    Core["vkp-core (#![no_std] + alloc)"]
    CLI["vkp-cli (img-pgp binary)"]
    FFI["vkp-ffi (cdylib + staticlib + vkp.h)"]
    WASM["vkp-wasm (wasm32-unknown-unknown)"]
    CLI --> Core
    FFI --> Core
    WASM --> Core
  end

  subgraph Web["Static Web Studio & Library (web/)"]
    WasmBin["web/vkp.wasm"]
    Bridge["web/wasm-bridge.js"]
    Lib["web/vkp-lib.mjs + .d.ts"]
    Studio["web/index.html + app.js + sw.js"]
    Embed["web/embed.html"]
    WASM -. "web/build-wasm.sh" .-> WasmBin
    WasmBin --> Bridge
    Bridge --> Lib
    Bridge --> Studio
    Lib --> Embed
  end
```

---

## 1. Crate Map

| Crate          | Path               | Purpose & Key Dependencies                                                                                                                                                                                                                                                                                                                                                                    |
| :------------- | :----------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`vkp-core`** | `crates/vkp-core/` | Pure-Rust, zero-`unsafe`, `#![no_std]` + `alloc` domain engine. Implements RFC 9380 `expand_message_xmd` (SHA-256), Taproot-style P-256 key derivation (`p256`), RFC 6979 ECDSA, OpenPGP v4 packet/armor/S2K codec (`sha2`, `sha1`, `aes`, `cfb-mode`, `zeroize`), `.vkp` bundle codec, and Tier 1/2 verification. Default `image-codecs` feature enables pure-Rust `png` and `jpeg-encoder`. |
| **`vkp-cli`**  | `crates/vkp-cli/`  | Native `img-pgp` binary built with `clap`, `serde_json`, and `getrandom`. Exposes `keygen`, `verify`, `inspect`, `sign`, `verify-sig`, `bundle`, `unbundle`, `canonicalize`, and `vectors`.                                                                                                                                                                                                   |
| **`vkp-ffi`**  | `crates/vkp-ffi/`  | Panic-safe (`catch_unwind`) C-ABI `cdylib` + `staticlib` with `include/vkp.h` (`cbindgen.toml`) and C smoke test (`tests/c_smoke.c`). Explicit `vkp_buffer_free` and `vkp_buffer_free_secret` (zeroizing) memory ownership.                                                                                                                                                                   |
| **`vkp-wasm`** | `crates/vkp-wasm/` | Zero-dependency `wasm32-unknown-unknown` `cdylib` compiled without `wasm-bindgen`. Exposes a minimal linear-memory ABI (`vkp_wasm_alloc`, `vkp_wasm_dealloc`, `vkp_wasm_result_*`, `vkp_wasm_error_*`, `vkp_wasm_clear_result`) consumed directly by `web/wasm-bridge.js`.                                                                                                                    |

---

## 2. Static Web Studio & Library (`web/`)

`web/` requires **no JS bundler** and is served directly from S3 + CloudFront (`https://img-pgp.cognotik.com/`):

- **`vkp.wasm`**: Compiled from `vkp-wasm` via `./web/build-wasm.sh` (~300 KB).
- **`wasm-bridge.js`**: Low-level `VkpWasm` loader (`WebAssembly.instantiateStreaming` with `ArrayBuffer` fallback) and linear-memory marshalling.
- **`vkp-lib.mjs` & `vkp-lib.d.ts`**: High-level typed ESM library wrapper (`createVkpClient`, `VkpClient`) suitable for embedding in third-party web apps and Node.js `>= 22`.
- **`index.html`, `app.js`, `styles.css`, `image-prep.js`**: Full offline-capable Studio PWA (Create, Verify, Sign, Math Explorer) with ThemeCAD themes (`themes.css`, `theme-manifest.js`), structured ring-buffer logger (`logger.js`), and `<dialog>` About modal.
- **`embed.html`**: Chromeless iframe embedding demo supporting `?theme=` / `postMessage` theme sync and live verification/avalanche widgets.
- **`manifest.webmanifest`, `sw.js`, `favicon.svg` + PNG icon set**: Offline PWA shell caching `vkp.wasm` and static assets (auto-disabled when running inside an iframe).

---

## 3. Build, Test & Deployment Outputs

- **Native CLI & FFI**: `cargo build --release --workspace` → `target/release/img-pgp`, `libvkp.so`, `libvkp.a`.
- **WASM Artifact**: `./web/build-wasm.sh` → `web/vkp.wasm` (verified against native test vectors by `node scripts/test-wasm.mjs`).
- **ThemeCAD**: `node ../../.themecad/themecad.mjs solve theme.themecad.js --strict --json` → `web/themes.css` + `web/theme-manifest.js`.
- **Quality Gate**: `node scripts/check.mjs` runs all Rust, `#![no_std]`, WASM parity, and ThemeCAD checks fail-at-end and writes `reports/check-summary.json`.
- **Infrastructure**: `terraform/` provisions S3 + CloudFront + ACM + Route53 for `img-pgp.cognotik.com`; `./deploy.sh` builds WASM, runs checks, syncs `web/` with `application/wasm` MIME type, and invalidates CloudFront.
