#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VkpWasm } from '../web/wasm-bridge.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

const wasmBytes = fs.readFileSync(path.join(root, 'web/vkp.wasm'));
const vecJson = JSON.parse(fs.readFileSync(path.join(root, 'test-vectors/vector1.json'), 'utf8'));
const vecPng = fs.readFileSync(path.join(root, 'test-vectors/vector1.png'));
const vecBundle = fs.readFileSync(path.join(root, 'test-vectors/vector1.vkp'));
const vecPubAsc = fs.readFileSync(path.join(root, 'test-vectors/vector1.pub.asc'));

const wasm = await VkpWasm.fromBytes(wasmBytes);

// 1. PNG hash parity
const hashRes = wasm.hashPng(vecPng);
assert.equal(hashRes.image_sha256, vecJson.image_sha256, 'WASM image_sha256 mismatch');

// 2. Deterministic keygen parity with native vector1
const seedBytes = new Uint8Array(32).fill(0x01);
const kg = wasm.keygen({
  pngBytes: vecPng,
  userId: vecJson.user_id,
  seedBytes,
  timestamp: vecJson.timestamp,
});
assert.equal(kg.fingerprint, vecJson.fingerprint, 'WASM fingerprint mismatch');
assert.equal(kg.base_public_key, vecJson.base_public_key, 'WASM base_public_key mismatch');
assert.equal(kg.tweak_scalar, vecJson.tweak_scalar, 'WASM tweak_scalar mismatch');
assert.equal(kg.public_key, vecJson.public_key, 'WASM public_key mismatch');

// 3. Bundle Tier 1 verification
const bRes = wasm.verifyBundle(vecBundle);
assert.equal(bRes.report.valid, true);
assert.equal(bRes.report.tier, 'tier1_full_png');
assert.equal(bRes.report.fingerprint, vecJson.fingerprint);

// 4. Cert-only Tier 2 and Cert+PNG Tier 1 verification
const t2 = wasm.verifyCert(vecPubAsc);
assert.equal(t2.report.valid, true);
assert.equal(t2.report.tier, 'tier2_cert_only');

const t1 = wasm.verifyCert(vecPubAsc, vecPng);
assert.equal(t1.report.valid, true);
assert.equal(t1.report.tier, 'tier1_full_png');

// 5. Cleartext & Detached Sign + Verify round-trip
const enc = new TextEncoder();
const secBytes = enc.encode(kg.secret_cert_armored);
const msg = 'WASM <-> Native parity message';
const clearSigned = wasm.sign({
  secretCertBytes: secBytes,
  messageBytes: enc.encode(msg),
  cleartext: true,
  timestamp: vecJson.timestamp,
});
const clearVer = wasm.verifySig({
  certOrBundleBytes: vecBundle,
  sigBytes: enc.encode(clearSigned),
});
assert.equal(clearVer.valid, true);
assert.equal(clearVer.extracted_text, msg);

const detSigned = wasm.sign({
  secretCertBytes: secBytes,
  messageBytes: enc.encode(msg),
  cleartext: false,
  timestamp: vecJson.timestamp,
});
const detVer = wasm.verifySig({
  certOrBundleBytes: vecBundle,
  messageBytes: enc.encode(msg),
  sigBytes: enc.encode(detSigned),
});
assert.equal(detVer.valid, true);

console.log('PASS: WASM byte-for-byte parity with native VKP v1.0 test vectors verified!');
