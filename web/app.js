import { VkpWasm } from './wasm-bridge.js';
import { inspectPngHeader, loadImageFromBlob, renderCropToCanvas } from './image-prep.js';
import { themes, applyTheme } from './theme-manifest.js';
import {
  LOG_LEVELS,
  buildDiagnosticsReport,
  createLogger,
  getLogLevel,
  installGlobalErrorHandlers,
  setLogLevel,
} from './logger.js';

const log = createLogger('studio');
installGlobalErrorHandlers('global');

const textEncoder = new TextEncoder();
const THEME_STORAGE_KEY = 'img-pgp-theme';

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
let deferredInstallPrompt = null;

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

function setupThemeSwitcher() {
  const select = $('theme-select');
  if (!select) return;

  const sysOpt = document.createElement('option');
  sysOpt.value = 'system';
  sysOpt.textContent = 'Theme: System';
  select.append(sysOpt);

  for (const t of themes) {
    const opt = document.createElement('option');
    opt.value = t.id;
    opt.textContent = t.label;
    select.append(opt);
  }

  let saved = 'system';
  try {
    saved = localStorage.getItem(THEME_STORAGE_KEY) || 'system';
  } catch {
    // Ignore storage errors
  }

  const urlTheme = new URLSearchParams(window.location.search).get('theme');
  const initial = urlTheme || saved;
  select.value = initial;
  applyTheme(initial);

  select.addEventListener('change', () => {
    const next = select.value;
    applyTheme(next);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Ignore storage errors
    }
    log.info('Theme changed', { theme: next });
  });
}

function setupPwa() {
  const isEmbedded = window.self !== window.top;
  if (isEmbedded) {
    log.debug('Embedded iframe detected; skipping service worker registration');
    return;
  }

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker
      .register('./sw.js', { scope: './' })
      .then((reg) => log.debug('Service worker registered', { scope: reg.scope }))
      .catch((err) => log.warn('Service worker registration failed', { message: err.message }));
  }

  const installBtn = $('btn-install-pwa');
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    installBtn?.classList.remove('hidden');
    log.info('PWA install prompt available');
  });

  installBtn?.addEventListener('click', async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    const { outcome } = await deferredInstallPrompt.userChoice;
    log.info('PWA install prompt resolved', { outcome });
    deferredInstallPrompt = null;
    installBtn.classList.add('hidden');
  });
}

function setupAboutModal() {
  const dialog = $('about-dialog');
  const openBtn = $('btn-about');
  const closeBtn = $('btn-about-close');
  const levelSelect = $('about-log-level');
  const copyBtn = $('btn-copy-diag');
  const diagStatus = $('diag-status');
  if (!dialog) return;

  for (const lvl of LOG_LEVELS) {
    const opt = document.createElement('option');
    opt.value = lvl;
    opt.textContent = lvl;
    levelSelect.append(opt);
  }
  levelSelect.value = getLogLevel();

  levelSelect.addEventListener('change', () => {
    setLogLevel(levelSelect.value);
    log.info('Log level updated', { level: levelSelect.value });
  });

  openBtn?.addEventListener('click', () => {
    levelSelect.value = getLogLevel();
    diagStatus.textContent = '';
    dialog.showModal();
  });

  closeBtn?.addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', (e) => {
    if (e.target === dialog) dialog.close();
  });

  copyBtn?.addEventListener('click', async () => {
    const report = buildDiagnosticsReport({
      wasmLoaded: Boolean(wasm),
      hasGeneratedIdentity: Boolean(currentIdentity),
    });
    try {
      await navigator.clipboard.writeText(report);
      diagStatus.textContent = 'Copied!';
    } catch {
      diagStatus.textContent = 'Clipboard unavailable';
    }
  });
}

function setupTabs() {
  const tabs = Array.from(document.querySelectorAll('.tab-btn[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('.tab-panel[role="tabpanel"]'));
  if (tabs.length === 0) return;

  function activateTab(targetBtn, { moveFocus = false } = {}) {
    const targetPanelId = targetBtn.getAttribute('aria-controls') || `tab-${targetBtn.dataset.tab}`;

    for (const btn of tabs) {
      const isSelected = btn === targetBtn;
      btn.classList.toggle('active', isSelected);
      btn.setAttribute('aria-selected', String(isSelected));
      btn.tabIndex = isSelected ? 0 : -1;
    }

    for (const panel of panels) {
      const isActive = panel.id === targetPanelId;
      panel.classList.toggle('active', isActive);
      panel.hidden = !isActive;
    }

    if (moveFocus) {
      targetBtn.focus();
      targetBtn.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }

    log.debug('Switched tab', { tab: targetBtn.dataset.tab });
  }

  tabs.forEach((btn, idx) => {
    btn.addEventListener('click', () => {
      activateTab(btn);
    });

    btn.addEventListener('keydown', (e) => {
      let nextIndex = null;
      if (e.key === 'ArrowRight') {
        nextIndex = (idx + 1) % tabs.length;
      } else if (e.key === 'ArrowLeft') {
        nextIndex = (idx - 1 + tabs.length) % tabs.length;
      } else if (e.key === 'Home') {
        nextIndex = 0;
      } else if (e.key === 'End') {
        nextIndex = tabs.length - 1;
      }

      if (nextIndex !== null) {
        e.preventDefault();
        activateTab(tabs[nextIndex], { moveFocus: true });
      }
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
  log.info('Loaded source image', {
    name: file.name,
    bytes: buf.byteLength,
    exact512Png: keygenExactPng,
  });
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
    const strong = document.createElement('strong');
    strong.textContent = chk.name;
    const detail = document.createElement('div');
    detail.className = 'muted';
    detail.textContent = chk.detail;
    txt.append(strong, detail);
    li.append(b, txt);
    list.append(li);
  }
}

async function init() {
  setupThemeSwitcher();
  setupAboutModal();
  setupPwa();
  setupTabs();

  // Close Docs menu on outside click
  document.addEventListener('click', (e) => {
    const menu = $('docs-menu');
    if (menu && menu.open && !menu.contains(e.target)) {
      menu.open = false;
    }
  });

  try {
    wasm = await VkpWasm.init('./vkp.wasm');
    const st = $('wasm-status');
    st.textContent = 'vkp.wasm ready';
    st.classList.add('ready');
    log.info('WASM runtime initialized');
  } catch (err) {
    $('wasm-status').textContent = `WASM load failed: ${err.message}`;
    log.error('Failed to initialize vkp.wasm', { message: err.message });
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

      log.info('Generated VKP identity', {
        fingerprint: out.fingerprint,
        keyId: out.key_id,
        encrypted: passphrase.length > 0,
      });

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
      log.warn('Keygen failed', { message: err.message });
    }
  });

  $('dl-pub').addEventListener('click', () => {
    if (!currentIdentity) return;
    downloadBytes(
      textEncoder.encode(currentIdentity.public_cert_armored),
      `${currentIdentity.key_id}-pub.asc`,
      'application/pgp-keys'
    );
  });
  $('dl-sec').addEventListener('click', () => {
    if (!currentIdentity) return;
    downloadBytes(
      textEncoder.encode(currentIdentity.secret_cert_armored),
      `${currentIdentity.key_id}-sec.asc`,
      'application/pgp-keys'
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
      log.info('Verification completed', {
        valid: res.report.valid,
        tier: res.report.tier,
        fingerprint: res.report.fingerprint,
      });
    } catch (err) {
      $('verify-empty').classList.remove('hidden');
      $('verify-empty').textContent = `Verification error: ${err.message}`;
      $('verify-output').classList.add('hidden');
      log.warn('Verification failed', { message: err.message });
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
      if (!signSecBytes)
        throw new Error('Load a secret key or click "Use Current Identity Secret Key"');
      const sig = wasm.sign({
        secretCertBytes: signSecBytes,
        passphrase: $('sign-pass').value,
        messageBytes: textEncoder.encode($('sign-msg').value),
        cleartext,
      });
      $('sign-out').value = sig;
      $('vsig-sig').value = sig;
      $('vsig-msg').value = cleartext ? '' : $('sign-msg').value;
      log.info('Signed message', { cleartext });
    } catch (err) {
      $('sign-out').value = `Error: ${err.message}`;
      log.warn('Signing failed', { message: err.message });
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
      log.info('Signature verification completed', { valid: res.valid });
    } catch (err) {
      $('vsig-result').classList.remove('hidden');
      const badge = $('vsig-badge');
      badge.classList.remove('badge-ok');
      badge.classList.add('badge-err');
      badge.textContent = `Error: ${err.message}`;
      log.warn('Signature verification error', { message: err.message });
    }
  });

  // Tab 4: Avalanche Explorer
  $('btn-avalanche').addEventListener('click', () => {
    const seed = new Uint8Array(32).fill(0x77);
    const ts = 1735000000;
    const png1 = wasm.syntheticPng(10);

    const canvas = document.createElement('canvas');
    canvas.width = 512;
    canvas.height = 512;
    const blob = new Blob([png1], { type: 'image/png' });
    loadImageFromBlob(blob).then((img) => {
      const rgba = new Uint8Array(renderCropToCanvas(img, canvas).buffer);
      const rgbaFlipped = rgba.slice();
      rgbaFlipped[0] ^= 0x01;
      const png2 = wasm.canonicalizeRgba(rgbaFlipped);

      const id1 = wasm.keygen({
        pngBytes: png1,
        userId: 'Avalanche Demo',
        seedBytes: seed,
        timestamp: ts,
      });
      const id2 = wasm.keygen({
        pngBytes: png2,
        userId: 'Avalanche Demo',
        seedBytes: seed,
        timestamp: ts,
      });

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
      log.info('Ran 1-bit pixel flip avalanche demo');
    });
  });
}

init();
