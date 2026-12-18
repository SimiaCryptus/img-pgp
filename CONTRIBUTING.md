# Contributing to Visual Key Protocol (`img-pgp`)

Thank you for your interest in contributing to **Visual Key Protocol (`img-pgp`)**! This repository is part of the [Cognotik Tools](https://tools.cognotik.com) suite and follows the suite's Rust + Static WebAssembly conventions.

## Prerequisites

- **Rust** (stable toolchain) with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target:
  ```bash
  rustup target add wasm32-unknown-unknown
  ```
- **Node.js** `>= 22.0.0` (for WASM parity tests, ThemeCAD verification, and `scripts/check.mjs`)
- **Optional**: `gpg` (GnuPG 2.4+) for bidirectional OpenPGP interoperability tests (`./scripts/test-gpg-interop.sh`) and a C compiler (`cc`) for the C-ABI smoke test (`crates/vkp-ffi/tests/c_smoke.c`).

## Local Development Workflow

1. **Build and test the Rust workspace**:
   ```bash
   cargo test --workspace
   cargo check -p vkp-core --no-default-features
   ```
2. **Rebuild WebAssembly when modifying `vkp-core` or `vkp-wasm`**:
   ```bash
   ./web/build-wasm.sh
   node scripts/test-wasm.mjs
   ```
3. **Run the fail-at-end quality gate before opening a PR**:
   ```bash
   node scripts/check.mjs
   ```
   This runs `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace --locked`, `#![no_std]` verification, WASM-vs-native parity checks, and ThemeCAD token validation.
4. **Serve the Studio UI locally**:
   ```bash
   python3 -m http.server 8080 --directory web
   ```
   Open `http://localhost:8080/` (Studio) or `http://localhost:8080/embed.html` (chromeless embed demo).

## Code & Protocol Standards

- **Zero `unsafe` in `vkp-core`**: Keep the core cryptographic and packet-parsing crate `#![no_std]` + `alloc` compatible and strictly bounds-checked.
- **Deterministic Test Vectors**: Any change affecting key derivation, canonical RGBA hashing, OpenPGP packet serialization, or `.vkp` bundle layout must preserve or explicitly version `test-vectors/vector1.*` and pass both `cargo test --workspace` and `node scripts/test-wasm.mjs`.
- **Secret Hygiene**: Wrap private scalars and passphrases in `Zeroizing<T>`. Never log passphrases, seeds, or secret key material in Rust or browser logs.
- **ThemeCAD Tokens**: Do not hand-edit `web/themes.css` or `web/theme-manifest.js`. Edit `theme.themecad.js` and regenerate via ThemeCAD.
- **Structured Logging**: In `web/`, use `web/logger.js` (`createLogger(scope)`) instead of raw `console.log` calls.
- **Documentation**: Update the relevant file in `docs/` (`model.md`, `format.md`, `cli.md`, `embedding.md`, `architecture.md`, `security.md`, `onboarding.md`) whenever public interfaces or protocol details change.

## Pull Request Expectations

- Keep PRs focused on a single feature, bug fix, or documentation improvement.
- Ensure `node scripts/check.mjs` passes with zero warnings or failures.
- Include unit or integration tests for new behavior, and run `./scripts/test-gpg-interop.sh` if modifying OpenPGP packet encoding or signatures.

## License

By contributing, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0**, matching [LICENSE](LICENSE).
