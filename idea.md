The protocol should make the image a mandatory cryptographic component of the public key, not optional profile metadata. It should remain agnostic about image content: a face, turtle, or cartoon is equally valid.

# **Visual Key Protocol (VKP)**

**Version:** 0.1 Draft  
**Status:** Proposed

## **1\. Purpose**

VKP defines asymmetric cryptographic identities bound to immutable 512×512 PNG images.

Each identity consists of:

- A canonical PNG image.
- A publicly verifiable derived public key.
- A corresponding secret private key.

The image serves as the human-recognizable representation of the cryptographic identity.

VKP does not establish real-world identity or require facial recognition.

## **2\. Cryptographic primitives**

VKP uses:

- A standardized prime-order elliptic-curve group with generator GG and order nn.
- SHA-256 for hashing.
- A domain-separated hash-to-scalar function.
- A compatible digital signature scheme.

All implementations MUST use the same specified curve, encodings, and hash-to-scalar algorithm.

## **3\. Image canonicalization**

The identity image MUST:

1. Be a valid PNG.
2. Have dimensions of exactly 512×512 pixels.
3. Decode to 8-bit RGBA pixels.
4. Use a deterministic, standardized decoding procedure.
5. Be hashed using its canonical row-major RGBA pixel representation.

PNG metadata, compression settings, and ancillary chunks MUST NOT influence identity derivation.

Define:

h=HashToScalar⁡("VKP-v1-image"∥RGBA⁡(I))h=\\operatorname{HashToScalar}( \\text{"VKP-v1-image"}\\parallel\\operatorname{RGBA}(I) )

The canonical pixel representation MUST include every pixel, including alpha.

## **4\. Key generation**

Generate a cryptographically random secret scalar:

s∈\[1,n−1\]s\\in\[1,n-1\]

Calculate the base public key:

Q=sGQ=sG

Derive the image-bound keypair:

k=(s+h) mod n\\boxed{k=(s+h)\\bmod n} P=Q+hG\\boxed{P=Q+hG}

If k=0k=0, key generation MUST restart.

Here:

- ss: secret base scalar.
- QQ: public base point.
- hh: image-derived scalar.
- kk: effective private key.
- PP: image-bound public key.

The effective private key MUST remain confidential.

## **5\. Public key bundle**

A VKP public identity MUST contain:

| Field           | Description                    |
| --------------- | ------------------------------ |
| `version`       | Protocol version               |
| `algorithm`     | Cryptographic suite identifier |
| `image`         | Canonical 512×512 PNG          |
| `basePublicKey` | Encoded point QQ               |
| `publicKey`     | Encoded point PP               |

The image MUST accompany the public key whenever a complete VKP identity is distributed.

A canonical binary serialization MUST be defined before interoperable deployment.

## **6\. Public verification**

Given a public bundle, a verifier MUST:

1. Validate the protocol version and algorithm.
2. Decode and validate the PNG.
3. Compute the canonical image scalar hh.
4. Decode and validate QQ and PP.
5. Calculate:

P′=Q+hGP'=Q+hG

6. Accept the bundle only if:

P′=P\\boxed{P'=P}

Verification requires no secret information.

This proves that the public bundle satisfies VKP's image-binding equation. It does not prove who selected the image or who controls the private key.

## **7\. Signing and authentication**

VKP identities MAY sign messages using the effective private key kk.

Signatures MUST be verified against the derived public key PP.

Applications requiring proof of key ownership MUST verify a signature over an application-specific challenge.

## **8\. Identity semantics**

- The image is immutable for a given identity.
- Different canonical pixel data generally produces a different derived public key.
- Identical images MAY be used by multiple identities.
- Multiple identities MAY depict the same person or object.
- Image contents carry no mandatory semantic meaning.
- No biometric uniqueness is asserted.
- A changed image constitutes a different VKP identity, subject to the extremely unlikely possibility of a cryptographic collision.

## **9\. Security considerations**

1. **Public images:** The image and public bundle reveal no private scalar under the discrete-logarithm assumption.
2. **Impersonation:** Anyone may create another identity using the same image. Image ownership is not established.
3. **Key substitution:** The derivation equation alone does not authenticate a bundle. Applications MUST establish trust in the public key separately.
4. **Private-key storage:** Secret scalars MUST be generated using cryptographically secure randomness and stored securely.
5. **Canonicalization:** Implementations MUST reject unsupported image representations rather than silently reinterpret pixels.
6. **Cryptographic agility:** Algorithm identifiers MUST prevent incompatible derivations from being confused.

## **10\. Design principle**

**A VKP identity is a cryptographic key whose public representation necessarily includes its defining image.**

The image is not an avatar attached to an identity.

It is an immutable input to the identity's cryptographic construction.

---

### **Outstanding specification decisions**

Before implementation, version 1.0 needs:

1. A specific elliptic curve and signature algorithm.
2. Exact hash-to-scalar and point-encoding rules.
3. A canonical binary bundle format.
4. Test vectors for key generation and verification.

**Important limitation:** This construction binds an image to a public key, but does not make the image uniquely determine that key. The base public key QQ is also an input. This is necessary to preserve a secret private key while allowing public verification.

**Yes. The compatibility layer should be straightforward.** The key insight is that VKP doesn't need a new public-key format at all. It can be a deterministic **OpenPGP key-generation procedure** that outputs ordinary OpenPGP keys with photographic user IDs.

There are two wrinkles: image encoding and cryptographic algorithm compatibility.

## **1\. Use standard OpenPGP keys**

The pipeline becomes:

1. Accept a 512×512 PNG.
2. Canonicalize its decoded pixels.
3. Derive an image-dependent keypair using a secret random scalar.
4. Encode that keypair as a standard OpenPGP key.
5. Attach the image as a certified photographic user ID.
6. Export ordinary OpenPGP public and secret key material.

No custom key packet is necessary.

Existing OpenPGP implementations can verify signatures using the resulting key without understanding how it was generated.

OpenPGP already supports photographic user attributes, including embedded images and certifications. [\[gnupg.org\]](https://gnupg.org/%28en%29/documentation/manuals/gnupg-2.0/OpenPGP-Key-Management.html), [\[ietf.org\]](https://www.ietf.org/archive/id/draft-gallagher-openpgp-user-attributes-01.html)

## **2\. The PNG/JPEG wrinkle**

Traditional OpenPGP photographic identities use JPEG.

GnuPG's `addphoto` command, for example, expects a JPEG file. [\[gnupg.org\]](https://gnupg.org/%28en%29/documentation/manuals/gnupg-2.0/OpenPGP-Key-Management.html)

So I would distinguish:

- **Canonical source:** 512×512 PNG, used for cryptographic derivation.
- **Photographic identity:** Deterministically encoded JPEG, embedded in the OpenPGP certificate.

This preserves compatibility with existing implementations.

However, JPEG is lossy. The JPEG alone cannot reliably reconstruct the exact original PNG pixels.

Therefore, if you want recipients to verify the VKP derivation using only the exported OpenPGP public certificate, you need to include the canonical PNG pixel digest somewhere in the certificate.

That could be a signed notation or a dedicated extension.

Alternatively, recipients could receive the PNG separately.

## **3\. The curve-selection wrinkle**

Our earlier construction was:

k=(s+h) mod nk=(s+h)\\bmod n P=(s+h)GP=(s+h)G

This works naturally with elliptic-curve signing schemes whose private keys are scalars.

But **you cannot simply substitute this construction into Ed25519's standard seed-based key generation** and assume compatibility.

Ed25519 uses a specific private-seed expansion and signing procedure. [\[rfc-editor.org\]](https://www.rfc-editor.org/info/rfc8032/)

For a first implementation, I would favor a conventional ECDSA curve supported by OpenPGP, such as NIST P-256.

That makes scalar-based key generation much simpler.

The output is still a normal OpenPGP ECDSA key.

## **4\. Suggested compatibility architecture**

**VKP generation layer**

(PNG,s)→(k,P)(\\text{PNG},s)\\rightarrow(k,P)

**OpenPGP serialization layer**

- Standard ECDSA public-key packet.
- Standard secret-key packet.
- Photographic user attribute containing JPEG.
- Self-certification signature.
- Signed notation containing the canonical PNG digest and VKP algorithm version.

**Verification**

A VKP-aware client additionally checks the image derivation.

An ordinary OpenPGP client simply sees a valid PGP key with a photograph.

This is the important property:

**VKP-aware software gets stronger structural image binding, while existing OpenPGP software continues to work normally.**

## **5\. One correction to our earlier design**

There's an important subtlety in the proposed public verification formula:

P=Q+hGP=Q+hG

Although this proves that the supplied values satisfy the equation, it doesn't prove the creator actually generated the key from the image.

For any existing public key PP and arbitrary image, someone can calculate:

Q=P−hGQ=P-hG

So the equation can be satisfied retroactively for any image.

That means the construction is useful for deterministic derivation from an independently established base key, but **not as standalone proof that the image was chosen before the key existed**.

A signed image digest already provides the practical integrity guarantee most applications need.

---

### **My recommendation**

Build VKP as a **profile for generating OpenPGP certificates**, not a replacement for OpenPGP.

The first version could require:

- 512×512 PNG source image.
- Standard P-256 keypair.
- Image-dependent private-key derivation.
- Standard OpenPGP photographic user ID.
- Signed VKP metadata containing the original image digest.
- Fully standard OpenPGP serialization.

That gives you backward compatibility without modifying existing PGP implementations.
