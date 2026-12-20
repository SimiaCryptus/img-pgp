# Embedding Visual Key Protocol (`img-pgp`)

`img-pgp` can be embedded into browser applications, Node.js `>= 22` services, static documentation pages, or native C/C++/Python/Go hosts through three integration surfaces:

1. **Typed ESM Wrapper (`web/vkp-lib.mjs` + `web/vkp-lib.d.ts`)** — zero-dependency JavaScript/TypeScript API over `vkp.wasm`.
2. **Chromeless Iframe (`web/embed.html`)** — drop-in interactive verification & avalanche widget with theme synchronization.
3. **C-ABI Native Library (`crates/vkp-ffi`)** — linkable `libvkp.a` / `libvkp.so` + `include/vkp.h`.

---

## 1. Typed ESM Library (`web/vkp-lib.mjs`)

### Browser Usage

```js
import { createVkpClient } from 'https://img-pgp.cognotik.com/vkp-lib.mjs';

const vkp = await createVkpClient({
  wasmUrl: 'https://img-pgp.cognotik.com/vkp.wasm',
});

// Generate a synthetic 512x512 PNG and bind a P-256 OpenPGP identity to it
const pngBytes = vkp.syntheticPng(7);
const identity = vkp.keygen({
  pngBytes,
  userId: 'Alice Example <alice@example.com>',
});

// Verify the generated .vkp bundle at Tier 1
const result = vkp.verifyBundle(identity.bundleBytes);
console.log(result.report.tier, result.report.valid, identity.fingerprint);
```

### Node.js (`>= 22`) Usage

```js
import fs from 'node:fs';
import { createVkpClientFromBytes } from './web/vkp-lib.mjs';

const vkp = await createVkpClientFromBytes(fs.readFileSync('./web/vkp.wasm'));
const { image_sha256 } = vkp.hashPng(fs.readFileSync('./test-vectors/vector1.png'));
console.log(image_sha256);
```

### API Surface (`VkpClient`)

| Method                             | Signature                                             | Description                                                                                                   |
| :--------------------------------- | :---------------------------------------------------- | :------------------------------------------------------------------------------------------------------------ |
| `hashPng(pngBytes)`                | `(Uint8Array) => { image_sha256, width, height }`     | Canonical 512×512 PNG decode & SHA-256 digest                                                                 |
| `canonicalizeRgba(rgbaBytes)`      | `(Uint8Array) => Uint8Array`                          | Encode 1,048,576-byte RGBA buffer to metadata-free PNG                                                        |
| `syntheticPng(tag?)`               | `(number?) => Uint8Array`                             | Deterministic synthetic 512×512 test PNG                                                                      |
| `keygen(options)`                  | `(KeygenOptions) => KeygenResult`                     | Derive Taproot-style P-256 identity, OpenPGP certs, and `.vkp` bundle (`bundleBytes` decoded as `Uint8Array`) |
| `verifyCert(certBytes, pngBytes?)` | `(Uint8Array \| string, Uint8Array?) => VerifyResult` | Tier 1 (with PNG) or Tier 2 (cert-only) verification                                                          |
| `verifyBundle(bundleBytes)`        | `(Uint8Array) => VerifyResult`                        | Tier 1 verification of a self-contained `.vkp` bundle                                                         |
| `sign(options)`                    | `(SignOptions) => string`                             | Create OpenPGP detached or cleartext signature                                                                |
| `verifySig(options)`               | `(VerifySigOptions) => VerifySigResult`               | Verify signature against `.vkp` bundle or public `.asc`                                                       |

All instances are isolated (each `createVkpClient` owns its own `WebAssembly.Instance` linear memory) and never mutate globals.

---

## 2. Chromeless Iframe (`web/embed.html`)

Embed the interactive verification & 1-bit avalanche explorer without navigation chrome:

```html
<iframe
  src="https://img-pgp.cognotik.com/embed.html?theme=dark&mode=verify"
  title="Visual Key Protocol Verifier"
  width="100%"
  height="540"
  style="border: 1px solid #2a364d; border-radius: 12px"
  sandbox="allow-scripts"
></iframe>
```

### Query Parameters

| Parameter | Values                                                                           | Default                       | Effect                                   |
| :-------- | :------------------------------------------------------------------------------- | :---------------------------- | :--------------------------------------- |
| `theme`   | Any of the 13 ThemeCAD theme names (`dark`, `light`, `nordic`, `synthwave`, ...) | System `prefers-color-scheme` | Applies `[data-theme="..."]` immediately |
| `mode`    | `verify` \| `avalanche`                                                          | `verify`                      | Initial embedded view                    |

### `postMessage` Protocol

- **Host → Embed**: `{ type: 'vkp:set-theme', theme: 'light' }` switches the ThemeCAD palette dynamically.
- **Embed → Host**: `{ type: 'vkp:ready', version: '0.1.0' }` fires when `vkp.wasm` finishes loading; `{ type: 'vkp:verified', valid, tier, fingerprint }` fires whenever a verification completes.

---

## 3. Native C-ABI (`vkp-ffi`)

Link against `libvkp.a` (static) or `libvkp.so` / `libvkp.dylib` (shared) using `crates/vkp-ffi/include/vkp.h`:

```bash
cargo build --release -p vkp-ffi
cc -Wall -Wextra -Werror \
  -Icrates/vkp-ffi/include \
  crates/vkp-ffi/tests/c_smoke.c \
  target/release/libvkp.a -lpthread -ldl -lm \
  -o c_smoke
```

Every C entry point catches panics via `catch_unwind`, returns a `VkpStatus` enum (`0` = `VKP_STATUS_OK`), and records human-readable error strings retrievable via `vkp_last_error()`. Always free returned `VkpBuffer` structs with `vkp_buffer_free()` (or `vkp_buffer_free_secret()` for secret key material, which zeroizes memory before freeing).

---

## 4. Security & CSP Requirements

- `vkp-lib.mjs` and `embed.html` perform **zero network requests** beyond fetching `vkp.wasm` (or none at all when using `createVkpClientFromBytes`).
- No `eval`, `new Function`, or inline scripts are used.
- For strict Content Security Policy headers, allow `script-src 'self' 'wasm-unsafe-eval'`.
- When running inside an iframe, the Studio Service Worker (`sw.js`) automatically no-ops.
