import { VkpWasm } from './wasm-bridge.js';
import {
  inspectPngHeader,
  loadImageFromBlob,
  renderCropToCanvas,
} from './image-prep.js';

const textEncoder = new TextEncoder();

let wasm = null;
let keygenPngBytes = null;
let keygenSourceImg = null;
let keygenExactPng = false;
let currentIdentity = null;

let verifyCertBytes = null;
let verifyCertIsBundle = false;
let verifyPngBytes = null;

let signSecBytes = null;
let vsigCertBytes = null;

const $ = (id) => document.getElementById(id);

function bytesFromBase64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function downloadBytes(bytes, filename, mime = 'application/octet-stream') {
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function renderKv(container, pairs) {
  container.innerHTML = '';
  for (const [k, v] of pairs) {
    const div = document.createElement('div');
    div.className = 'kv-item';
    const keyEl = document.createElement('div');
    keyEl.className = 'kv-key';
    keyEl.textContent = k;
    const valEl = document.createElement('div');
    valEl.className = 'kv-val';
    valEl.textContent = v;
    div.append(keyEl, valEl);
    container.append(div);
  }
}

function setupTabs() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $(`tab-${btn.dataset.tab}`).classList.add('active');
    });
  });
}

function setupDropZone(zoneEl, inputEl, onFile) {
  zoneEl.addEventListener('dragover', (e) => {
    e.preventDefault();
    zoneEl.classList.add('dragover');
  });
  zoneEl.addEventListener('dragleave', () => zoneEl.classList.remove('dragover'));
  zoneEl.addEventListener('drop', (e) => {
    e.preventDefault();
    zoneEl.classList.remove('dragover');
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      onFile(e.dataTransfer.files[0]);
    }
  });
  inputEl.addEventListener('change', () => {
    if (inputEl.files && inputEl.files[0]) {
      onFile(inputEl.files[0]);
    }
  });
}

async function handleKeygenImageFile(file) {
  const buf = new Uint8Array(await file.arrayBuffer());
  const hdr = inspectPngHeader(buf);
  const badge = $('img-mode-badge');
  badge.classList.remove('hidden', 'badge-ok', 'badge-warn');

  const img = await loadImageFromBlob(new Blob([buf], { type: file.type || 'image/png' }));
  keygenSourceImg = img;
  $('keygen-preview-wrap').classList.remove('hidden');

  if (hdr && hdr.width === 512 && hdr.height === 512) {
    keygenExactPng = true;
    keygenPngBytes = buf;
    $('crop-controls').classList.add('hidden');
    badge.textContent = 'Exact 512x512 PNG';
    badge.classList.add('badge-ok');
    renderCropToCanvas(img, $('crop-canvas'), { zoom: 1, offsetX: 0, offsetY: 0 });
  } else {
    keygenExactPng = false;
    keygenPngBytes = null;
    $('crop-controls').classList.remove('hidden');
    $('crop-zoom').value = '1';
    $('crop-x').value = '0';
    $('crop-y').value = '0';
    badge.textContent = `Cropping ${img.naturalWidth}x${img.naturalHeight} -> 512x512 PNG`;
    badge.classList.add('badge-warn');
    updateCropPreview();
  }
  $('btn-keygen').disabled = !wasm;
}

function updateCropPreview() {
  if (!keygenSourceImg || keygenExactPng) return;
  const zoom = parseFloat($('crop-zoom').value);
  const offsetX = parseFloat($('crop-x').value);
  const offsetY = parseFloat($('crop-y').value);
  renderCropToCanvas(keygenSourceImg, $('crop-canvas'), { zoom, offsetX, offsetY });
  keygenPngBytes = null;
}

function ensureCanonicalPngBytes() {
  if (keygenPngBytes) return keygenPngBytes;
  if (!keygenSourceImg) throw new Error('Select or generate a 512x512 image first');
  const canvas = $('crop-canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  const rgba = new Uint8Array(ctx.getImageData(0, 0, 512, 512).data.buffer);
  keygenPngBytes = wasm.canonicalizeRgba(rgba);
  return keygenPngBytes;
}

function renderVerificationResult(res) {
  const { report, jpeg_base64, png_base64 } = res;
  $('verify-empty').classList.add('hidden');
  $('verify-output').classList.remove('hidden');

  const badge = $('verify-tier-badge');
  badge.classList.remove('badge-ok', 'badge-warn', 'badge-err');
  if (report.valid && report.tier === 'tier1_full_png') {
    badge.textContent = 'VALID — TIER 1 (FULL 512x512 PNG)';
    badge.classList.add('badge-ok');
  } else if (report.valid && report.tier === 'tier2_cert_only') {
    badge.textContent = 'VALID — TIER 2 (CERT ONLY; PNG NOT SUPPLIED)';
    badge.classList.add('badge-warn');
  } else {
    badge.textContent = 'VERIFICATION FAILED';
    badge.classList.add('badge-err');
  }

  $('verify-uid').textContent = report.user_id || '(No User ID)';
  const photoEl = $('verify-photo');
  if (png_base64) {
    photoEl.src = `data:image/png;base64,${png_base64}`;
    photoEl.classList.remove('hidden');
  } else if (jpeg_base64) {
    photoEl.src = `data:image/jpeg;base64,${jpeg_base64}`;
    photoEl.classList.remove('hidden');
  } else {
    photoEl.classList.add('hidden');
  }

  renderKv($('verify-kv'), [
    ['OpenPGP v4 Fingerprint', (report.fingerprint || 'n/a').toUpperCase()],
    ['Key ID', (report.key_id || 'n/a').toUpperCase()],
    ['H_img (Canonical RGBA SHA-256)', report.image_sha256_hex || 'n/a'],
    ['Base Public Key Q (compressed)', report.base_public_key_hex || 'n/a'],
    ['Derived Public Key P (compressed)', report.public_key_hex || 'n/a'],
  ]);

  const list = $('verify-checks');
  list.innerHTML = '';
  for (const chk of report.checks) {
    const li = document.createElement('li');
    li.className = 'check-item';
    const b = document.createElement('span');
    b.className = `badge ${chk.passed ? 'badge-ok' : 'badge-err'}`;
    b.textContent = chk.passed ? 'PASS' : 'FAIL';
    const txt = document.createElement('div');
    txt.innerHTML = `<strong>${chk.name}</strong><div class="muted">${chk.detail}</div>`;
    li.append(b, txt);
    list.append(li);
  }
}

async function init() {
  setupTabs();

  try {
    wasm = await VkpWasm.init('./vkp.wasm');
    const st = $('wasm-status');
    st.textContent = 'vkp.wasm ready (P-256 / RFC 9380 / OpenPGP v4)';
    st.classList.add('ready');
  } catch (err) {
    $('wasm-status').textContent = `WASM load failed: ${err.message}`;
    return;
  }

  // Tab 1: Create Identity
  setupDropZone($('keygen-drop'), $('keygen-file'), handleKeygenImageFile);
  ['crop-zoom', 'crop-x', 'crop-y'].forEach((id) => {
    $(id).addEventListener('input', updateCropPreview);
  });

  $('btn-synthetic').addEventListener('click', async () => {
    const tag = Math.floor(Math.random() * 255);
    const png = wasm.syntheticPng(tag);
    const file = new File([png], `synthetic-${tag}.png`, { type: 'image/png' });
    await handleKeygenImageFile(file);
  });

  $('btn-keygen').addEventListener('click', () => {
    try {
      const pngBytes = ensureCanonicalPngBytes();
      const userId = $('uid-input').value.trim();
      const passphrase = $('pass-input').value;
      const seedHex = $('seed-input').value.trim();
      let seedBytes = null;
      if (seedHex.length > 0) {
        if (!/^[0-9a-fA-F]{64}$/.test(seedHex)) {
          throw new Error('Deterministic seed must be exactly 64 hex characters');
        }
        seedBytes = new Uint8Array(32);
        for (let i = 0; i < 32; i++) {
          seedBytes[i] = parseInt(seedHex.slice(i * 2, i * 2 + 2), 16);
        }
      }

      const out = wasm.keygen({ pngBytes, userId, passphrase, seedBytes });
      currentIdentity = {
        ...out,
        pngBytes,
        bundleBytes: bytesFromBase64(out.bundle_base64),
      };

      $('keygen-msg').textContent = 'Identity generated!';
      $('keygen-result').classList.remove('hidden');
      renderKv($('keygen-kv'), [
        ['OpenPGP v4 Fingerprint', out.fingerprint.toUpperCase()],
        ['Key ID', out.key_id.toUpperCase()],
        ['H_img = SHA-256("VKP-v1-image" || RGBA)', out.image_sha256],
        ['Base Public Key Q = s*G', out.base_public_key],
        ['Key-Committed Tweak t = HashToScalar(Q || H_img)', out.tweak_scalar],
        ['Derived Public Key P = Q + t*G', out.public_key],
      ]);
      $('gpg-snippet').textContent =
        `gpg --import ${out.key_id}-pub.asc\n` +
        `gpg --list-keys --list-options show-photos ${out.fingerprint.toUpperCase()}`;

      $('btn-verify-current').disabled = false;
      $('btn-use-current-sec').disabled = false;
      $('btn-use-current-pub').disabled = false;
    } catch (err) {
      $('keygen-msg').textContent = `Error: ${err.message}`;
    }
  });

  $('dl-pub').addEventListener('click', () => {
    if (!currentIdentity) return;
    downloadBytes(
      textEncoder.encode(currentIdentity.public_cert_armored),
      `${currentIdentity.key_id}-pub.asc`,
      'application/pgp-keys',
    );
  });
  $('dl-sec').addEventListener('click', () => {
    if (!currentIdentity) return;
    downloadBytes(
      textEncoder.encode(currentIdentity.secret_cert_armored),
      `${currentIdentity.key_id}-sec.asc`,
      'application/pgp-keys',
    );
  });
  $('dl-png').addEventListener('click', () => {
    if (!currentIdentity) return;
    downloadBytes(currentIdentity.pngBytes, `${currentIdentity.key_id}-512x512.png`, 'image/png');
  });
  $('dl-bundle').addEventListener('click', () => {
    if (!currentIdentity) return;
    downloadBytes(currentIdentity.bundleBytes, `${currentIdentity.key_id}.vkp`);
  });

  // Tab 2: Verify & Inspect
  setupDropZone($('verify-cert-drop'), $('verify-cert-file'), async (file) => {
    verifyCertBytes = new Uint8Array(await file.arrayBuffer());
    verifyCertIsBundle =
      verifyCertBytes.length >= 4 &&
      verifyCertBytes[0] === 0x56 &&
      verifyCertBytes[1] === 0x4b &&
      verifyCertBytes[2] === 0x50 &&
      verifyCertBytes[3] === 0x00;
    $('btn-verify-run').disabled = false;
    runVerify();
  });

  setupDropZone($('verify-png-drop'), $('verify-png-file'), async (file) => {
    verifyPngBytes = new Uint8Array(await file.arrayBuffer());
    $('verify-png-name').textContent = `Loaded PNG: ${file.name} (${verifyPngBytes.length} bytes)`;
    if (verifyCertBytes) runVerify();
  });

  function runVerify() {
    if (!verifyCertBytes) return;
    try {
      const res = verifyCertIsBundle
        ? wasm.verifyBundle(verifyCertBytes)
        : wasm.verifyCert(verifyCertBytes, verifyPngBytes);
      renderVerificationResult(res);
    } catch (err) {
      $('verify-empty').classList.remove('hidden');
      $('verify-empty').textContent = `Verification error: ${err.message}`;
      $('verify-output').classList.add('hidden');
    }
  }

  $('btn-verify-run').addEventListener('click', runVerify);
  $('btn-verify-current').addEventListener('click', () => {
    if (!currentIdentity) return;
    verifyCertBytes = currentIdentity.bundleBytes;
    verifyCertIsBundle = true;
    verifyPngBytes = null;
    runVerify();
  });

  // Tab 3: Sign & Verify
  $('btn-use-current-sec').addEventListener('click', () => {
    if (!currentIdentity) return;
    signSecBytes = textEncoder.encode(currentIdentity.secret_cert_armored);
    $('sign-pass').value = $('pass-input').value;
  });
  $('sign-sec-file').addEventListener('change', async (e) => {
    if (e.target.files && e.target.files[0]) {
      signSecBytes = new Uint8Array(await e.target.files[0].arrayBuffer());
    }
  });

  function doSign(cleartext) {
    try {
      if (!signSecBytes) throw new Error('Load a secret key or click "Use Current Identity Secret Key"');
      const sig = wasm.sign({
        secretCertBytes: signSecBytes,
        passphrase: $('sign-pass').value,
        messageBytes: textEncoder.encode($('sign-msg').value),
        cleartext,
      });
      $('sign-out').value = sig;
      $('vsig-sig').value = sig;
      if (!cleartext) {
        $('vsig-msg').value = $('sign-msg').value;
      } else {
        $('vsig-msg').value = '';
      }
    } catch (err) {
      $('sign-out').value = `Error: ${err.message}`;
    }
  }
  $('btn-sign-clear').addEventListener('click', () => doSign(true));
  $('btn-sign-detach').addEventListener('click', () => doSign(false));

  $('btn-use-current-pub').addEventListener('click', () => {
    if (!currentIdentity) return;
    vsigCertBytes = currentIdentity.bundleBytes;
  });
  $('vsig-cert-file').addEventListener('change', async (e) => {
    if (e.target.files && e.target.files[0]) {
      vsigCertBytes = new Uint8Array(await e.target.files[0].arrayBuffer());
    }
  });

  $('btn-verify-sig').addEventListener('click', () => {
    try {
      if (!vsigCertBytes) throw new Error('Load a .vkp bundle or public .asc key first');
      const sigText = $('vsig-sig').value;
      const msgText = $('vsig-msg').value;
      const isCleartext = sigText.includes('-----BEGIN PGP SIGNED MESSAGE-----');
      const res = wasm.verifySig({
        certOrBundleBytes: vsigCertBytes,
        messageBytes: isCleartext ? null : textEncoder.encode(msgText),
        sigBytes: textEncoder.encode(sigText),
      });

      $('vsig-result').classList.remove('hidden');
      const badge = $('vsig-badge');
      badge.classList.remove('badge-ok', 'badge-err');
      badge.textContent = res.valid ? 'VALID SIGNATURE & VKP IDENTITY' : 'INVALID SIGNATURE';
      badge.classList.add(res.valid ? 'badge-ok' : 'badge-err');
      $('vsig-signer').textContent = res.identity.user_id || '';
      const photo = $('vsig-photo');
      if (res.jpeg_base64) {
        photo.src = `data:image/jpeg;base64,${res.jpeg_base64}`;
        photo.classList.remove('hidden');
      } else {
        photo.classList.add('hidden');
      }
      renderKv($('vsig-kv'), [
        ['Signature Valid', String(res.signature_valid)],
        ['Identity Tier', res.identity.tier],
        ['Signer Fingerprint', (res.identity.fingerprint || 'n/a').toUpperCase()],
      ]);
    } catch (err) {
      $('vsig-result').classList.remove('hidden');
      const badge = $('vsig-badge');
      badge.classList.remove('badge-ok');
      badge.classList.add('badge-err');
      badge.textContent = `Error: ${err.message}`;
    }
  });

  // Tab 4: Avalanche Explorer
  $('btn-avalanche').addEventListener('click', () => {
    const seed = new Uint8Array(32).fill(0x77);
    const ts = 1735000000;
    const png1 = wasm.syntheticPng(10);

    // Decode via canvas, flip 1 LSB of pixel (0,0), re-encode canonical PNG
    const canvas = document.createElement('canvas');
    canvas.width = 512;
    canvas.height = 512;
    const blob = new Blob([png1], { type: 'image/png' });
    loadImageFromBlob(blob).then((img) => {
      const rgba = new Uint8Array(renderCropToCanvas(img, canvas).buffer);
      const rgbaFlipped = rgba.slice();
      rgbaFlipped[0] ^= 0x01; // Flip 1 single bit in the entire 1 MiB image!
      const png2 = wasm.canonicalizeRgba(rgbaFlipped);

      const id1 = wasm.keygen({ pngBytes: png1, userId: 'Avalanche Demo', seedBytes: seed, timestamp: ts });
      const id2 = wasm.keygen({ pngBytes: png2, userId: 'Avalanche Demo', seedBytes: seed, timestamp: ts });

      const out = $('avalanche-output');
      out.classList.remove('hidden');
      out.innerHTML = '';
      for (const [label, id, png] of [
        ['Original 512x512 PNG', id1, png1],
        ['1-Bit Flipped PNG (Pixel 0,0 Red LSB ^= 1)', id2, png2],
      ]) {
        const card = document.createElement('div');
        card.className = 'card';
        const imgUrl = URL.createObjectURL(new Blob([png], { type: 'image/png' }));
        card.innerHTML = `<h3>${label}</h3><div class="preview-wrap"><img class="preview-img" src="${imgUrl}" alt="${label}" /></div><div class="kv-list"></div>`;
        renderKv(card.querySelector('.kv-list'), [
          ['Base Key Q (same seed)', id.base_public_key],
          ['H_img', id.image_sha256],
          ['Tweak t = HashToScalar(Q || H_img)', id.tweak_scalar],
          ['Derived Key P = Q + t*G', id.public_key],
          ['OpenPGP Fingerprint', id.fingerprint.toUpperCase()],
        ]);
        out.append(card);
      }
    });
  });
}

init();
