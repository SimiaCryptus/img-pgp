// Zero-dependency ES6 WebAssembly bridge for `vkp.wasm` (vkp-wasm).

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class VkpWasm {
  constructor(instance) {
    this.instance = instance;
    this.exp = instance.exports;
  }

  static async init(wasmUrl = './vkp.wasm') {
    let instance;
    const res = await fetch(wasmUrl);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} fetching ${wasmUrl}`);
    }
    if (WebAssembly.instantiateStreaming) {
      try {
        const out = await WebAssembly.instantiateStreaming(res.clone(), {});
        instance = out.instance;
      } catch {
        const buf = await res.arrayBuffer();
        const out = await WebAssembly.instantiate(buf, {});
        instance = out.instance;
      }
    } else {
      const buf = await res.arrayBuffer();
      const out = await WebAssembly.instantiate(buf, {});
      instance = out.instance;
    }
    return new VkpWasm(instance);
  }

  static async fromBytes(wasmBytes) {
    const out = await WebAssembly.instantiate(wasmBytes, {});
    return new VkpWasm(out.instance);
  }

  _allocBytes(bytes) {
    if (!bytes || bytes.length === 0) return { ptr: 0, len: 0 };
    const ptr = this.exp.vkp_wasm_alloc(bytes.length);
    new Uint8Array(this.exp.memory.buffer, ptr, bytes.length).set(bytes);
    return { ptr, len: bytes.length };
  }

  _free({ ptr, len }) {
    if (ptr && len > 0) {
      this.exp.vkp_wasm_dealloc(ptr, len);
    }
  }

  _readResultBytes(clearAfter = false) {
    const ptr = this.exp.vkp_wasm_result_ptr();
    const len = this.exp.vkp_wasm_result_len();
    const copy = new Uint8Array(this.exp.memory.buffer, ptr, len).slice();
    if (clearAfter) {
      this.exp.vkp_wasm_clear_result();
    }
    return copy;
  }

  _readError() {
    const ptr = this.exp.vkp_wasm_error_ptr();
    const len = this.exp.vkp_wasm_error_len();
    if (len === 0) return 'Unknown WASM error';
    return textDecoder.decode(new Uint8Array(this.exp.memory.buffer, ptr, len));
  }

  hashPng(pngBytes) {
    const png = this._allocBytes(pngBytes);
    try {
      const rc = this.exp.vkp_wasm_hash_png(png.ptr, png.len);
      if (rc !== 0) throw new Error(this._readError());
      return JSON.parse(textDecoder.decode(this._readResultBytes()));
    } finally {
      this._free(png);
    }
  }

  canonicalizeRgba(rgbaBytes) {
    const rgba = this._allocBytes(rgbaBytes);
    try {
      const rc = this.exp.vkp_wasm_canonicalize_rgba(rgba.ptr, rgba.len);
      if (rc !== 0) throw new Error(this._readError());
      return this._readResultBytes();
    } finally {
      this._free(rgba);
    }
  }

  syntheticPng(tag = 1) {
    const rc = this.exp.vkp_wasm_synthetic_png(tag & 0xff);
    if (rc !== 0) throw new Error(this._readError());
    return this._readResultBytes();
  }

  keygen({ pngBytes, userId, passphrase = '', seedBytes = null, timestamp = null }) {
    const seed = seedBytes || crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(8));
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const ts = timestamp !== null ? timestamp >>> 0 : Math.floor(Date.now() / 1000) >>> 0;

    const pngBuf = this._allocBytes(pngBytes);
    const uidBuf = this._allocBytes(textEncoder.encode(userId));
    const passBuf = this._allocBytes(
      passphrase ? textEncoder.encode(passphrase) : new Uint8Array(0)
    );
    const seedBuf = this._allocBytes(seed);
    const saltBuf = this._allocBytes(salt);
    const ivBuf = this._allocBytes(iv);

    try {
      const rc = this.exp.vkp_wasm_keygen(
        pngBuf.ptr,
        pngBuf.len,
        uidBuf.ptr,
        uidBuf.len,
        passBuf.ptr,
        passBuf.len,
        seedBuf.ptr,
        saltBuf.ptr,
        ivBuf.ptr,
        ts
      );
      if (rc !== 0) throw new Error(this._readError());
      // Clear linear memory result buffer immediately after copying out secret key
      return JSON.parse(textDecoder.decode(this._readResultBytes(true)));
    } finally {
      this._free(pngBuf);
      this._free(uidBuf);
      this._free(passBuf);
      this._free(seedBuf);
      this._free(saltBuf);
      this._free(ivBuf);
    }
  }

  verifyCert(certBytes, pngBytes = null) {
    const certBuf = this._allocBytes(certBytes);
    const pngBuf = this._allocBytes(pngBytes || new Uint8Array(0));
    try {
      const rc = this.exp.vkp_wasm_verify_cert(certBuf.ptr, certBuf.len, pngBuf.ptr, pngBuf.len);
      if (rc !== 0) throw new Error(this._readError());
      return JSON.parse(textDecoder.decode(this._readResultBytes()));
    } finally {
      this._free(certBuf);
      this._free(pngBuf);
    }
  }

  verifyBundle(bundleBytes) {
    const bBuf = this._allocBytes(bundleBytes);
    try {
      const rc = this.exp.vkp_wasm_verify_bundle(bBuf.ptr, bBuf.len);
      if (rc !== 0) throw new Error(this._readError());
      return JSON.parse(textDecoder.decode(this._readResultBytes()));
    } finally {
      this._free(bBuf);
    }
  }

  sign({ secretCertBytes, passphrase = '', messageBytes, cleartext = false, timestamp = null }) {
    const ts = timestamp !== null ? timestamp >>> 0 : Math.floor(Date.now() / 1000) >>> 0;
    const secBuf = this._allocBytes(secretCertBytes);
    const passBuf = this._allocBytes(
      passphrase ? textEncoder.encode(passphrase) : new Uint8Array(0)
    );
    const msgBuf = this._allocBytes(messageBytes);
    try {
      const rc = this.exp.vkp_wasm_sign(
        secBuf.ptr,
        secBuf.len,
        passBuf.ptr,
        passBuf.len,
        msgBuf.ptr,
        msgBuf.len,
        ts,
        cleartext ? 1 : 0
      );
      if (rc !== 0) throw new Error(this._readError());
      return textDecoder.decode(this._readResultBytes());
    } finally {
      this._free(secBuf);
      this._free(passBuf);
      this._free(msgBuf);
    }
  }

  verifySig({ certOrBundleBytes, messageBytes = null, sigBytes }) {
    const certBuf = this._allocBytes(certOrBundleBytes);
    const msgBuf = this._allocBytes(messageBytes || new Uint8Array(0));
    const sigBuf = this._allocBytes(sigBytes);
    try {
      const rc = this.exp.vkp_wasm_verify_sig(
        certBuf.ptr,
        certBuf.len,
        msgBuf.ptr,
        msgBuf.len,
        sigBuf.ptr,
        sigBuf.len
      );
      if (rc !== 0) throw new Error(this._readError());
      return JSON.parse(textDecoder.decode(this._readResultBytes()));
    } finally {
      this._free(certBuf);
      this._free(msgBuf);
      this._free(sigBuf);
    }
  }
}
