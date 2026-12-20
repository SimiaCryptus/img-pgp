# `img-pgp` CLI Reference

`img-pgp` is the native Rust command-line interface for creating, inspecting, verifying, bundling, and signing with Visual Key Protocol (VKP v1.0) identities.

## Installation

```bash
# Install latest prebuilt release (or local build when inside repo)
curl -fsSL https://raw.githubusercontent.com/SimiaCryptus/img-pgp/main/install.sh | sh

# Or build from source
cargo build --release -p vkp-cli
```

## Synopsis

```text
img-pgp [OPTIONS] <COMMAND>

Global Options:
  -h, --help       Print help
  -V, --version    Print version
```

### Stream & Exit Code Contract

- **`stdout`**: Reserved exclusively for command output (human summary, `--json` payload, armored keys/signatures, or hex digests).
- **`stderr`**: All errors (`error: ...`) and CLI usage diagnostics.
- **Exit Codes**:
  - `0` — Success (valid input / verification passed)
  - `1` — Domain or runtime failure (verification failed, invalid PNG/certificate, I/O error, bad passphrase)
  - `2` — CLI argument / usage error (from `clap`)

---

## Subcommands

### `img-pgp keygen`

Generate a VKP v1.0 OpenPGP identity from a canonical 512×512 PNG.

| Flag                     | Required | Default     | Description                                                                                    |
| :----------------------- | :------: | :---------- | :--------------------------------------------------------------------------------------------- |
| `--image <PATH>`         |   Yes    | —           | Path to a 512×512 PNG image                                                                    |
| `--user-id <STRING>`     |   Yes    | —           | OpenPGP User ID (e.g. `"Alice Example <alice@example.com>"`)                                   |
| `--out-pub <PATH>`       |    No    | stdout*     | Output path for ASCII-armored public key (`.asc`)                                              |
| `--out-sec <PATH>`       |    No    | —           | Output path for ASCII-armored secret key (`.asc`)                                              |
| `--out-bundle <PATH>`    |    No    | —           | Output path for self-contained `.vkp` binary bundle                                            |
| `--passphrase-env <VAR>` |    No    | —           | Environment variable containing secret-key passphrase                                          |
| `--passphrase <STR>`     |    No    | —           | Passphrase directly on CLI (testing/automation only; takes precedence over `--passphrase-env`) |
| `--seed-hex <64HEX>`     |    No    | CSPRNG      | 64-character hex seed for deterministic key generation                                         |
| `--timestamp <U32>`      |    No    | Current UTC | Unix timestamp for key and signature creation                                                  |
| `--json`                 |    No    | `false`     | Emit machine-readable JSON summary to `stdout`                                                 |

_\*If none of `--out-pub`, `--out-sec`, `--out-bundle`, or `--json` are set, the armored public key is printed to `stdout`._

```bash
img-pgp keygen \
  --image avatar-512.png \
  --user-id "Alice Example <alice@example.com>" \
  --passphrase-env VKP_PASSPHRASE \
  --out-pub alice.pub.asc \
  --out-sec alice.sec.asc \
  --out-bundle alice.vkp
```

---

### `img-pgp verify`

Verify a `.vkp` bundle (Tier 1) or an OpenPGP certificate (Tier 2 alone, or Tier 1 with `--image`). Exits non-zero if verification fails.

| Flag              |           Required            | Description                                                 |
| :---------------- | :---------------------------: | :---------------------------------------------------------- |
| `--bundle <PATH>` | Either `--bundle` or `--cert` | Path to `.vkp` binary bundle (Tier 1)                       |
| `--cert <PATH>`   | Either `--bundle` or `--cert` | Path to OpenPGP public certificate (`.asc` or `.pgp`)       |
| `--image <PATH>`  |              No               | Canonical 512×512 PNG for Tier 1 verification with `--cert` |
| `--json`          |              No               | Emit structured `VerificationReport` JSON to `stdout`       |

```bash
img-pgp verify --bundle alice.vkp --json
img-pgp verify --cert alice.pub.asc --image avatar-512.png
img-pgp verify --cert alice.pub.asc
```

---

### `img-pgp inspect`

Inspect a VKP certificate or `.vkp` bundle and optionally extract embedded assets.

| Argument / Flag         | Required | Description                                                        |
| :---------------------- | :------: | :----------------------------------------------------------------- |
| `<INPUT>`               |   Yes    | Path to `.asc`, `.pgp`, or `.vkp` file                             |
| `--extract-jpeg <PATH>` |    No    | Write embedded OpenPGP JPEG photo to `<PATH>`                      |
| `--extract-png <PATH>`  |    No    | Write lossless 512×512 PNG from a `.vkp` bundle to `<PATH>`        |
| `--extract-cert <PATH>` |    No    | Write armored public OpenPGP cert from a `.vkp` bundle to `<PATH>` |
| `--json`                |    No    | Emit structured JSON metadata                                      |

---

### `img-pgp sign`

Sign a file or `stdin` (`-` or omitted) using a VKP secret key.

| Argument / Flag          | Required | Default     | Description                                                              |
| :----------------------- | :------: | :---------- | :----------------------------------------------------------------------- |
| `--sec <PATH>`           |   Yes    | —           | Path to VKP secret key (`.asc` or `.pgp`)                                |
| `--passphrase-env <VAR>` |    No    | —           | Environment variable containing passphrase                               |
| `--passphrase <STR>`     |    No    | —           | Passphrase directly on CLI                                               |
| `--cleartext`            |    No    | `false`     | Emit an OpenPGP Cleartext Signed Message instead of a detached signature |
| `--timestamp <U32>`      |    No    | Current UTC | Unix signature timestamp                                                 |
| `[INPUT]`                |    No    | `stdin`     | Input file path, or `-` for `stdin`                                      |
| `-o, --output <PATH>`    |    No    | `stdout`    | Output path for armored signature                                        |

```bash
echo "Release v1.0.0" | img-pgp sign --sec alice.sec.asc --cleartext -o release.signed.asc
```

---

### `img-pgp verify-sig`

Verify a detached or cleartext OpenPGP signature against a VKP public key or `.vkp` bundle.

| Argument / Flag  |   Required    | Description                                                     |
| :--------------- | :-----------: | :-------------------------------------------------------------- |
| `--cert <PATH>`  |      Yes      | Path to VKP public certificate (`.asc`/`.pgp`) or `.vkp` bundle |
| `--image <PATH>` |      No       | Optional 512×512 PNG to enforce Tier 1 identity verification    |
| `--sig <PATH>`   |      Yes      | Path to detached `.asc` signature or cleartext signed message   |
| `[INPUT]`        | Detached only | Original message file (omit for cleartext signatures)           |
| `--json`         |      No       | Emit JSON verification result                                   |

---

### `img-pgp bundle` & `img-pgp unbundle`

Pack `(cert + 512×512 PNG)` into a `.vkp` bundle (verifying Tier 1 consistency first), or unpack a `.vkp` bundle back to PNG + armored certificate.

```bash
img-pgp bundle --cert alice.pub.asc --image avatar-512.png -o alice.vkp
img-pgp unbundle alice.vkp --out-png avatar-512.png --out-cert alice.pub.asc
```

---

### `img-pgp canonicalize`

Validate a 512×512 PNG, strip metadata into a clean 8-bit RGBA PNG (if `-o` is provided), and print its canonical `H_img` SHA-256 digest.

```bash
img-pgp canonicalize raw-512.png -o clean-512.png --json
```

---

### `img-pgp vectors`

Emit the canonical VKP v1.0 deterministic test vector as JSON (and optionally write `vector1.{png,pub.asc,sec.asc,vkp,json}` via `--write-dir <DIR>`).
