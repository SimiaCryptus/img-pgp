# Visual Key Protocol (VKP v1.0) — File & Wire Formats

This specification documents the file extensions, MIME types, OpenPGP v4 packet profile, and canonical binary `.vkp` bundle format used by `img-pgp`.

---

## 1. File Types & Extensions

| Artifact            | Extension(s)               | MIME Type                                                   | Purpose                                                                                     |
| :------------------ | :------------------------- | :---------------------------------------------------------- | :------------------------------------------------------------------------------------------ |
| **VKP Bundle**      | `.vkp`                     | `application/vnd.cognotik.vkp` (`application/octet-stream`) | Self-contained Tier 1 bundle containing lossless 512×512 PNG, keys, and binary OpenPGP cert |
| **Public Key**      | `.pub.asc`, `.asc`, `.pgp` | `application/pgp-keys`                                      | Standard OpenPGP v4 ECDSA P-256 public certificate with JPEG photo & VKP notations          |
| **Secret Key**      | `.sec.asc`, `.asc`         | `application/pgp-keys`                                      | Standard OpenPGP v4 ECDSA P-256 secret key (unencrypted or AES-256-CFB S2K)                 |
| **Canonical Image** | `.png`                     | `image/png`                                                 | Exact 512×512 lossless PNG bound to the identity                                            |
| **Signatures**      | `.sig.asc`, `.asc`         | `application/pgp-signature`                                 | Standard OpenPGP detached signature or cleartext signed message                             |

---

## 2. Canonical Binary `.vkp` Bundle Format

All multi-byte integers are **big-endian**. A valid `.vkp` bundle has the following exact byte layout:

| Offset / Order   | Field              | Size         | Encoding        | Description                                                        |
| :--------------- | :----------------- | :----------- | :-------------- | :----------------------------------------------------------------- |
| `0x00`           | `magic`            | 4 B          | `56 4B 50 00`   | ASCII `"VKP\0"`                                                    |
| `0x04`           | `version`          | 1 B          | `u8`            | Protocol version (`0x01`)                                          |
| `0x05`           | `suite_id`         | 1 B          | `u8`            | Cryptographic suite (`0x01` = `p256-sha256`)                       |
| `0x06`           | `flags`            | 2 B          | `u16` BE        | Bit 0 (`0x0001`): `HAS_OPENPGP_CERT`                               |
| `0x08`           | `base_public_key`  | 33 B         | SEC1 compressed | Base public key point $Q$ (`0x02`/`0x03 \|\| X`)                   |
| `0x29`           | `public_key`       | 33 B         | SEC1 compressed | Derived public key point $P = Q + tG$                              |
| `0x4A`           | `image_sha256`     | 32 B         | Raw bytes       | Canonical RGBA digest $H_{\text{img}}$                             |
| `0x6A`           | `png_len`          | 4 B          | `u32` BE        | Length of `png_bytes` ($1 \le \text{png\_len} \le 16{,}777{,}216$) |
| `0x6E`           | `png_bytes`        | `png_len` B  | Raw PNG         | Lossless 512×512 PNG bytes                                         |
| `0x6E + png_len` | `cert_len`         | 4 B          | `u32` BE        | Length of `cert_bytes` (`0` if `HAS_OPENPGP_CERT` is unset)        |
| `+4`             | `cert_bytes`       | `cert_len` B | OpenPGP packets | Raw binary OpenPGP v4 public certificate                           |
| Final 32 B       | `integrity_sha256` | 32 B         | Raw bytes       | SHA-256 over all preceding bytes (`0..len-32`)                     |

### Security Limits

- `png_len` MUST NOT exceed `16,777,216` bytes (16 MiB).
- Trailing bytes after `integrity_sha256` are rejected.
- `integrity_sha256` is verified in full before parsing embedded PNG or OpenPGP payloads.

---

## 3. OpenPGP v4 Certificate Profile (RFC 4880 / RFC 6637)

VKP certificates emit five standard OpenPGP v4 packets in sequence:

1. **Primary Key Packet** — Tag `6` (Public-Key) or Tag `5` (Secret-Key):
   - Version `0x04`, 4-byte big-endian Unix creation timestamp, Public-Key Algorithm `19` (`0x13` ECDSA).
   - Curve OID length `0x08`, OID `2A 86 48 CE 3D 03 01 07` (NIST P-256).
   - Public point MPI: bit-length `0x02 0x03` (515 bits) + 65-byte uncompressed point `0x04 || X || Y`.
   - Secret-Key (Tag `5`) secret material:
     - **Unencrypted**: S2K usage `0x00` + MPI($k$) + 2-octet checksum (`sum mod 65536`).
     - **Passphrase-protected**: S2K usage `0xFE` + Cipher `0x09` (AES-256) + S2K Type `0x03` (Iterated & Salted) + Hash `0x08` (SHA-256) + 8-byte random salt + coded count `0xE0` (16,777,216 bytes) + 16-byte random IV + AES-256-CFB(`MPI(k) || SHA-1(MPI(k))`).
   - **V4 Fingerprint**: `SHA-1(0x99 || u16_be(pk_body_len) || pk_body)` (20 bytes; Key ID = last 8 bytes).
2. **User ID Packet** — Tag `13`: UTF-8 identity string.
3. **User ID Self-Certification Signature** — Tag `2` (Version `4`, Type `0x13`, Algo `19`, Hash `8`):
   - **Hashed Subpackets**: Creation Time (`2`), Issuer Fingerprint (`33`), Key Flags (`27` = `0x03`), Primary User ID (`25` = `0x01`), Preferred Symmetric (`11`: `9, 7`), Preferred Hash (`21`: `8, 10`), Preferred Compression (`22`: `0`), Features (`30`: `0x01`), plus four **non-critical** human-readable (`0x80000000`) Notation Data subpackets (Type `20`):

| Notation Name                   | Value Format                             | Example             |
| :------------------------------ | :--------------------------------------- | :------------------ |
| `vkp-version@cognotik.com`      | Decimal integer                          | `1`                 |
| `vkp-suite@cognotik.com`        | Suite string                             | `p256-sha256`       |
| `vkp-base-key@cognotik.com`     | 66-char lowercase hex (compressed $Q$)   | `032e32f2...fad1f1` |
| `vkp-image-sha256@cognotik.com` | 64-char lowercase hex ($H_{\text{img}}$) | `4f9c6209...bd5699` |

- **Unhashed Subpackets**: Issuer Key ID (`16`, 8 bytes).

4. **User Attribute Packet (Photographic ID)** — Tag `17`:
   - Image Attribute Subpacket (Type `1`) with 16-byte v1 header (`10 00 01 01` + 12 zero bytes) followed immediately by the deterministic JFIF JPEG bytes.
5. **User Attribute Self-Certification Signature** — Tag `2` (Type `0x13`):
   - Carries the same four VKP Notation Data subpackets so the photo binding remains self-describing even if User IDs are stripped.

### ASCII Armor Framing

Standard RFC 4880 Base64 (64-character lines) + CRC-24 checksum (`=xxxx`) for `PGP PUBLIC KEY BLOCK`, `PGP PRIVATE KEY BLOCK`, `PGP SIGNATURE`, and `PGP SIGNED MESSAGE` (cleartext with dash-escaping).

---

## 4. Reference Test Vector (`test-vectors/vector1.json`)

The committed vector in `test-vectors/` freezes a deterministic VKP v1.0 identity (`synthetic_rgba_tag = 1`, `seed = 0x01 * 32`, `timestamp = 1735000000`, `user_id = "VKP Vector 1 <vector1@vkp.cognotik.com>"`):

- `image_sha256`: `4f9c620909f6e8c5f1c4c4d964cd17fafc4f4e90607c39a659af3c9cedbd5699`
- `base_public_key`: `032e32f2a5de3adc8156b03c68cfe64647763274b65727461a54b1010d45fad1f1`
- `tweak_scalar`: `29d9509ff5ee5c40905bedb95a5039341480065032cd5abc09f9b38e11f7f338`
- `public_key`: `0220f5728a0a877115fa5ecf009026d2d1ecaddbade9a76b892cf83461be604cca`
- `fingerprint`: `4d13ca70a4496f800b10f4a26c0e6cae52c3c258`
- `key_id`: `6c0e6cae52c3c258`
