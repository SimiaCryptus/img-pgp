/**
 * Thin typed ESM library wrapper around `vkp.wasm` (`VkpWasm`).
 * Works in modern browsers and Node.js >= 22 with zero external dependencies.
 */
import { VkpWasm } from './wasm-bridge.js';

const textEncoder = new TextEncoder();

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === 'string') return textEncoder.encode(input);
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError('Expected Uint8Array, ArrayBuffer, or string');
}

function decodeBase64(b64) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export class VkpClient {
  /** @param {VkpWasm} wasm */
  constructor(wasm) {
    this._wasm = wasm;
  }

  /** @param {Uint8Array} pngBytes */
  hashPng(pngBytes) {
    return this._wasm.hashPng(toUint8Array(pngBytes));
  }

  /** @param {Uint8Array} rgbaBytes */
  canonicalizeRgba(rgbaBytes) {
    return this._wasm.canonicalizeRgba(toUint8Array(rgbaBytes));
  }

  /** @param {number} [tag=1] */
  syntheticPng(tag = 1) {
    return this._wasm.syntheticPng(tag);
  }

  keygen({ pngBytes, userId, passphrase = '', seedBytes = null, timestamp = null }) {
    const raw = this._wasm.keygen({
      pngBytes: toUint8Array(pngBytes),
      userId,
      passphrase,
      seedBytes: seedBytes ? toUint8Array(seedBytes) : null,
      timestamp,
    });
    return {
      ...raw,
      bundleBytes: decodeBase64(raw.bundle_base64),
    };
  }

  verifyCert(certBytes, pngBytes = null) {
    return this._wasm.verifyCert(
      toUint8Array(certBytes),
      pngBytes ? toUint8Array(pngBytes) : null
    );
  }

  verifyBundle(bundleBytes) {
    return this._wasm.verifyBundle(toUint8Array(bundleBytes));
  }

  sign({ secretCertBytes, passphrase = '', messageBytes, cleartext = false, timestamp = null }) {
    return this._wasm.sign({
      secretCertBytes: toUint8Array(secretCertBytes),
      passphrase,
      messageBytes: toUint8Array(messageBytes),
      cleartext,
      timestamp,
    });
  }

  verifySig({ certOrBundleBytes, messageBytes = null, sigBytes }) {
    return this._wasm.verifySig({
      certOrBundleBytes: toUint8Array(certOrBundleBytes),
      messageBytes: messageBytes !== null ? toUint8Array(messageBytes) : null,
      sigBytes: toUint8Array(sigBytes),
    });
  }
}

/**
 * Instantiate an isolated VkpClient by fetching `vkp.wasm` (browser).
 * @param {{ wasmUrl?: string }} [options]
 */
export async function createVkpClient(options = {}) {
  const wasmUrl = options.wasmUrl ?? new URL('./vkp.wasm', import.meta.url).href;
  const wasm = await VkpWasm.init(wasmUrl);
  return new VkpClient(wasm);
}

/**
 * Instantiate an isolated VkpClient from raw WASM bytes (Node.js or preloaded buffer).
 * @param {Uint8Array | ArrayBuffer} wasmBytes
 */
export async function createVkpClientFromBytes(wasmBytes) {
  const wasm = await VkpWasm.fromBytes(wasmBytes);
  return new VkpClient(wasm);
}

export { VkpWasm };
