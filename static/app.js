/*
 * AES_FILEX frontend controller.
 *
 * Key handling: AES-256 keys are generated in the browser with
 * crypto.getRandomValues() and held only in memory. The key is transmitted to
 * the local API only for an encrypt/decrypt request and is never written to
 * browser storage, server storage or logs.
 */
(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const PAGE_META = {
    dashboard: ['Dashboard', 'Overview of your encryption session.'],
    encrypt: ['File Encryption', 'Encrypt a real file with AES-256-GCM.'],
    decrypt: ['File Decryption', 'Verify the authentication tag and restore a file.'],
    simulation: ['Real-World Scenario', 'Protecting confidential student academic records.'],
    learn: ['How AES-256-GCM Works', 'A practical cryptography primer.'],
  };

  const state = {
    key: null,                 // base64url, memory only
    keyFingerprint: null,
    keyRevealed: false,
    encryptFile: null,
    encryptResult: null,       // { buffer, name }
    decryptFile: null,
    decryptResult: null,       // { buffer, name, hash }
    sim: {
      file: null, bytes: null, hash: null, key: null,
      container: null, meta: null, plaintext: null, running: false,
    },
  };

  // ---------------------------------------------------------------------------
  // Utilities
  // ---------------------------------------------------------------------------

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[ch]));
  }

  function fmtBytes(bytes) {
    if (!Number.isFinite(bytes)) return '—';
    if (bytes < 1024) return `${bytes} B`;
    const units = ['KB', 'MB', 'GB'];
    let value = bytes / 1024;
    let index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
    return `${value.toFixed(value < 10 ? 2 : 1)} ${units[index]}`;
  }

  function b64url(bytes) {
    let binary = '';
    bytes.forEach((b) => { binary += String.fromCharCode(b); });
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function sha256Hex(buffer) {
    const digest = await crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function toast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast${type === 'error' ? ' error' : ''}`;
    el.innerHTML = `<svg class="icon"><use href="#i-${type === 'error' ? 'alert' : 'check-circle'}"></use></svg><span>${esc(message)}</span>`;
    $('#toastRegion').appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .25s'; }, 3600);
    setTimeout(() => el.remove(), 3900);
  }

  function alertBox(type, title, message) {
    const icon = type === 'error' ? 'alert' : type === 'success' ? 'check-circle' : 'info';
    return `<div class="alert alert-${type}"><svg class="icon"><use href="#i-${icon}"></use></svg><div><strong>${esc(title)}</strong>${esc(message)}</div></div>`;
  }

  function downloadBlob(buffer, filename, mime = 'application/octet-stream') {
    const blob = new Blob([buffer], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  function safeName(name) {
    return String(name || 'file').replace(/\\/g, '/').split('/').pop().replace(/[^\w.\- ()]/g, '_') || 'file';
  }

  async function postFile(path, file, key) {
    const form = new FormData();
    form.append('file', file, file.name || 'file');
    if (key) form.append('key', key);
    return fetch(path, { method: 'POST', body: form });
  }

  async function errorMessage(response, fallback) {
    try {
      const data = await response.json();
      return data.message || data.error || fallback;
    } catch (_) {
      return fallback;
    }
  }

  // Parses the AES_FILEX v1 container in the browser for display only.
  // Decryption itself always happens in the cryptographic backend.
  function parseContainer(buffer) {
    const bytes = new Uint8Array(buffer);
    const view = new DataView(buffer);
    if (bytes.length < 39) throw new Error('File is too short to be an AES_FILEX container.');
    const magic = String.fromCharCode(...bytes.slice(0, 8));
    if (magic !== 'AESFXENC') throw new Error('Unrecognised file format (missing AES_FILEX header).');
    const version = bytes[8];
    if (version !== 1) throw new Error(`Unsupported container version: ${version}.`);
    const nameLength = view.getUint16(10, false);
    const name = new TextDecoder('utf-8').decode(bytes.slice(12, 12 + nameLength));
    const nonceOffset = 12 + nameLength;
    const nonce = bytes.slice(nonceOffset, nonceOffset + 12);
    const sizeOffset = nonceOffset + 12;
    const plaintextSize = view.getUint32(sizeOffset, false);
    const headerLength = sizeOffset + 4;
    const sealed = bytes.slice(headerLength);
    if (sealed.length !== plaintextSize + 16) throw new Error('Container length does not match its header.');
    return {
      version,
      name: safeName(name),
      plaintextSize,
      headerLength,
      nonce,
      tag: sealed.slice(-16),
      ciphertext: sealed.slice(0, -16),
      containerSize: bytes.length,
    };
  }

  // ---------------------------------------------------------------------------
  // Navigation
  // ---------------------------------------------------------------------------

  function setView(name) {
    if (!PAGE_META[name]) return;
    $$('.view').forEach((section) => section.classList.toggle('active', section.id === `view-${name}`));
    $$('.nav-item').forEach((item) => item.classList.toggle('active', item.dataset.view === name));
    $('#breadcrumbView').textContent = PAGE_META[name][0];
    $('#pageTitle').textContent = PAGE_META[name][0];
    $('#pageSubtitle').textContent = PAGE_META[name][1];
    $('#sidebar').classList.remove('nav-open');
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  function setStep(stepperId, current) {
    const steps = $$(`#${stepperId} .step`);
    steps.forEach((step) => {
      const n = Number(step.dataset.step);
      step.classList.toggle('done', n < current);
      step.classList.toggle('active', n === current);
    });
  }

  function setLoading(button, loading, label) {
    if (loading) {
      if (!button.dataset.original) button.dataset.original = button.innerHTML;
      button.innerHTML = `<svg class="icon"><use href="#i-refresh"></use></svg> ${esc(label)}`;
      button.disabled = true;
    } else if (button.dataset.original) {
      button.innerHTML = button.dataset.original;
      delete button.dataset.original;
      button.disabled = false;
    }
  }

  // ---------------------------------------------------------------------------
  // Session statistics (actual activity only)
  // ---------------------------------------------------------------------------

  const STATS_KEY = 'aes_filex_session_stats';

  function loadStats() {
    try {
      const parsed = JSON.parse(sessionStorage.getItem(STATS_KEY));
      if (parsed && typeof parsed === 'object') {
        return { encrypted: 0, decrypted: 0, failed: 0, bytes: 0, activity: [], ...parsed };
      }
    } catch (_) { /* ignore malformed session data */ }
    return { encrypted: 0, decrypted: 0, failed: 0, bytes: 0, activity: [] };
  }

  let stats = loadStats();

  function saveStats() {
    try { sessionStorage.setItem(STATS_KEY, JSON.stringify(stats)); } catch (_) { /* storage disabled */ }
  }

  function logActivity(type, title, detail) {
    const time = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    stats.activity.unshift({ type, title, detail, time });
    stats.activity = stats.activity.slice(0, 12);
    saveStats();
    renderDashboard();
  }

  function renderDashboard() {
    $('#statEncrypted').textContent = stats.encrypted;
    $('#statDecrypted').textContent = stats.decrypted;
    $('#statFailed').textContent = stats.failed;
    const size = fmtBytes(stats.bytes);
    const parts = size.split(' ');
    $('#statBytes').innerHTML = `${esc(parts[0])} <small>${esc(parts[1] || '')}</small>`;

    const list = $('#activityList');
    if (!stats.activity.length) {
      list.innerHTML = '<div class="empty-state"><svg class="icon"><use href="#i-clock"></use></svg><p>No activity yet. Encrypt or decrypt a file to see it here.</p></div>';
      return;
    }
    list.innerHTML = stats.activity.slice(0, 5).map((item) => {
      const icon = item.type === 'encrypt' ? 'lock' : item.type === 'decrypt' ? 'check-circle' : 'alert';
      return `<div class="activity-item"><span class="activity-icon ${item.type === 'fail' ? 'fail' : ''}"><svg class="icon"><use href="#i-${icon}"></use></svg></span><div><strong>${esc(item.title)}</strong><span>${esc(item.detail)}</span></div><span class="activity-time">${esc(item.time)}</span></div>`;
    }).join('');
  }

  // ---------------------------------------------------------------------------
  // Encryption view
  // ---------------------------------------------------------------------------

  function updateEncryptButton() {
    $('#encryptBtn').disabled = !(state.encryptFile && state.key) || !!$('#encryptBtn').dataset.original;
  }

  function setEncryptFile(file) {
    if (!file) return;
    if (file.size > 25 * 1024 * 1024) {
      $('#encryptError').innerHTML = alertBox('error', 'File too large', 'The maximum supported file size is 25 MiB.');
      return;
    }
    state.encryptFile = file;
    state.encryptResult = null;
    $('#encryptError').innerHTML = '';
    $('#encryptResult').hidden = true;
    $('#encryptFileName').textContent = file.name;
    $('#encryptFileMeta').textContent = `${fmtBytes(file.size)} · ${file.type || 'application/octet-stream'}`;
    $('#encryptFileCard').hidden = false;
    setStep('encryptStepper', state.key ? 3 : 2);
    updateEncryptButton();
  }

  async function generateKey() {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    state.key = b64url(bytes);
    state.keyRevealed = false;
    const digest = await sha256Hex(bytes);
    state.keyFingerprint = digest.slice(0, 16).toUpperCase();

    $('#keyEmpty').hidden = true;
    $('#keyReady').hidden = false;
    $('#keyMasked').textContent = '•'.repeat(state.key.length);
    $('#keyPlain').textContent = state.key;
    $('#keyPlain').hidden = true;
    $('#keyMasked').hidden = false;
    $('#keyFingerprint').textContent = state.keyFingerprint;
    $('#toggleKey').innerHTML = '<svg class="icon"><use href="#i-eye"></use></svg> Reveal';
    setStep('encryptStepper', state.encryptFile ? 3 : 1);
    updateEncryptButton();
    toast('A fresh 256-bit AES key was generated in your browser.');
  }

  function toggleReveal() {
    state.keyRevealed = !state.keyRevealed;
    $('#keyMasked').hidden = state.keyRevealed;
    $('#keyPlain').hidden = !state.keyRevealed;
    $('#toggleKey').innerHTML = `<svg class="icon"><use href="#i-${state.keyRevealed ? 'eye-off' : 'eye'}"></use></svg> ${state.keyRevealed ? 'Hide' : 'Reveal'}`;
  }

  function exportKey() {
    if (!state.key) return;
    downloadBlob(state.key, `${safeName(state.encryptFile ? state.encryptFile.name : 'aes_filex')}.aes256.key`, 'text/plain');
    toast('Key exported. Store it separately from the encrypted file.');
  }

  function setProgress(percent, label, activeStep) {
    $('#progressBar').style.width = `${percent}%`;
    $('#progressPercent').textContent = `${percent}%`;
    $('#progressLabel').textContent = label;
    $$('#progressSteps li').forEach((li) => {
      const n = Number(li.dataset.p);
      li.classList.toggle('active', n === activeStep);
      li.classList.toggle('done', n < activeStep);
    });
  }

  async function doEncrypt() {
    if (!state.encryptFile || !state.key) return;
    const button = $('#encryptBtn');
    setLoading(button, true, 'Encrypting…');
    $('#encryptError').innerHTML = '';
    $('#encryptResult').hidden = true;
    $('#encryptProgress').hidden = false;
    setProgress(10, 'Preparing secure request…', 1);
    await delay(120);

    try {
      setProgress(35, 'Transmitting bytes to the AES-256-GCM engine…', 2);
      const response = await postFile('/api/encrypt', state.encryptFile, state.key);
      if (!response.ok) {
        const message = await errorMessage(response, 'Encryption failed. Please try again.');
        $('#encryptError').innerHTML = alertBox('error', 'Encryption failed', message);
        setProgress(0, 'Encryption stopped', 0);
        return;
      }
      const buffer = await response.arrayBuffer();
      setProgress(75, 'Verifying authenticated container structure…', 3);
      await delay(120);
      const meta = parseContainer(buffer);
      if (meta.version !== 1) throw new Error('Unexpected container version returned.');

      state.encryptResult = { buffer, name: meta.name };

      $('#resOriginalName').textContent = meta.name;
      $('#resOriginalSize').textContent = fmtBytes(meta.plaintextSize);
      $('#resContainerSize').textContent = fmtBytes(meta.containerSize);
      $('#resCipherPreview').textContent = Array.from(meta.ciphertext.slice(0, 32))
        .map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{1,32}/g).join('\n');

      setProgress(100, 'Encryption complete — tag generated', 4);
      setStep('encryptStepper', 4);
      $('#encryptResult').hidden = false;

      stats.encrypted += 1;
      stats.bytes += meta.plaintextSize;
      logActivity('encrypt', 'File encrypted', `${meta.name} · ${fmtBytes(meta.plaintextSize)} · AES-256-GCM`);
      toast('File encrypted and authenticated successfully.');
    } catch (error) {
      $('#encryptError').innerHTML = alertBox('error', 'Encryption failed', error.message);
      setProgress(0, 'Encryption stopped', 0);
    } finally {
      setLoading(button, false);
      updateEncryptButton();
    }
  }

  // ---------------------------------------------------------------------------
  // Decryption view
  // ---------------------------------------------------------------------------

  function updateDecryptButton() {
    $('#decryptBtn').disabled = !(state.decryptFile && $('#decryptKeyInput').value.trim()) || !!$('#decryptBtn').dataset.original;
  }

  async function inspectFile(file) {
    $('#inspectCard').hidden = true;
    $('#decryptMessage').innerHTML = '';
    $('#decryptResult').hidden = true;
    state.decryptResult = null;
    try {
      const response = await postFile('/api/inspect', file);
      if (!response.ok) {
        const message = await errorMessage(response, 'The file could not be inspected.');
        $('#decryptMessage').innerHTML = alertBox('error', 'Invalid encrypted file', message);
        setStep('decryptStepper', 1);
        return;
      }
      const meta = await response.json();
      $('#inspectFormat').textContent = `AES_FILEX v${meta.version}`;
      $('#inspectName').textContent = meta.originalName;
      $('#inspectSize').textContent = fmtBytes(meta.plaintextSize);
      $('#inspectContainerSize').textContent = fmtBytes(meta.containerSize);
      $('#inspectNonce').textContent = meta.nonceHex;
      $('#inspectTag').textContent = meta.tagHex;
      $('#inspectPreview').textContent = meta.ciphertextPreviewHex.match(/.{1,32}/g).join('\n');
      $('#inspectCard').hidden = false;
      setStep('decryptStepper', 3);
      updateDecryptButton();
    } catch (_) {
      $('#decryptMessage').innerHTML = alertBox('error', 'Inspection failed', 'The metadata engine could not be reached.');
    }
  }

  function setDecryptFile(file) {
    if (!file) return;
    state.decryptFile = file;
    $('#decryptFileName').textContent = file.name;
    $('#decryptFileMeta').textContent = `${fmtBytes(file.size)} · encrypted container`;
    $('#decryptFileCard').hidden = false;
    setStep('decryptStepper', 2);
    inspectFile(file);
  }

  async function doDecrypt() {
    const key = $('#decryptKeyInput').value.trim();
    if (!state.decryptFile || !key) return;
    const button = $('#decryptBtn');
    setLoading(button, true, 'Verifying…');
    $('#decryptMessage').innerHTML = '';
    $('#decryptResult').hidden = true;
    state.decryptResult = null;

    try {
      const response = await postFile('/api/decrypt', state.decryptFile, key);
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        const message = data.message || 'Decryption failed. The key or container is invalid.';
        // Exact required message is shown verbatim; no partial data is released.
        $('#decryptMessage').innerHTML = alertBox(
          'error',
          data.error === 'AUTHENTICATION_FAILED' ? 'Authentication failed' : 'Decryption failed',
          message
        );
        setStep('decryptStepper', 3);
        if (data.error === 'AUTHENTICATION_FAILED') {
          stats.failed += 1;
          logActivity('fail', 'Authentication failed', 'Wrong key or modified container — no plaintext released');
        }
        return;
      }
      const buffer = await response.arrayBuffer();
      const name = decodeURIComponent(response.headers.get('x-aesfilex-original-name') || state.decryptFile.name.replace(/\.fxenc$/i, ''));
      const hash = await sha256Hex(buffer);
      state.decryptResult = { buffer, name, hash };

      $('#restoredName').textContent = name;
      $('#restoredSize').textContent = fmtBytes(buffer.byteLength);
      $('#restoredHash').textContent = hash;
      $('#restoredVisualName').textContent = name;
      $('#decryptResult').hidden = false;
      setStep('decryptStepper', 4);
      $('#decryptMessage').innerHTML = alertBox('success', 'Authentication tag verified', 'The original file was restored byte-for-byte.');

      stats.decrypted += 1;
      logActivity('decrypt', 'File restored', `${name} · ${fmtBytes(buffer.byteLength)} · tag verified`);
      toast('Authentication succeeded. Original file restored.');
    } catch (error) {
      $('#decryptMessage').innerHTML = alertBox('error', 'Decryption failed', error.message);
    } finally {
      setLoading(button, false);
      updateDecryptButton();
    }
  }

  // ---------------------------------------------------------------------------
  // Real-world simulation
  // ---------------------------------------------------------------------------

  function setSimStage(number, status) {
    const stage = $(`#simStage${number}`);
    if (!stage) return;
    const badge = $('[data-status]', stage);
    badge.dataset.status = status;
    badge.textContent = status.charAt(0).toUpperCase() + status.slice(1);
    $('#simProgressBar').style.width = `${(number / 6) * 100}%`;
  }

  function hexDump(bytes, max = 96) {
    const rows = [];
    for (let offset = 0; offset < Math.min(bytes.length, max); offset += 16) {
      const chunk = Array.from(bytes.slice(offset, offset + 16));
      const hex = chunk.map((b) => b.toString(16).padStart(2, '0')).join(' ');
      rows.push(`${offset.toString(16).padStart(8, '0')}  ${hex}`);
    }
    return rows.join('\n');
  }

  async function simLoad() {
    const button = $('#simLoadBtn');
    setLoading(button, true, 'Loading…');
    try {
      const response = await fetch('/api/sample');
      if (!response.ok) throw new Error('Sample document is unavailable.');
      const buffer = await response.arrayBuffer();
      const file = new File([buffer], 'student_records.pdf', { type: 'application/pdf' });
      state.sim.file = file;
      state.sim.bytes = buffer;
      state.sim.hash = await sha256Hex(buffer);
      $('#simOriginalMeta').innerHTML = `<strong>${esc(file.name)}</strong>${fmtBytes(buffer.byteLength)} · valid PDF bytes<br>SHA-256: <span class="mono">${esc(state.sim.hash.slice(0, 24))}…</span><br>The file is currently readable plaintext.`;
      setSimStage(1, 'done');
      setSimStage(2, 'active');
      $('#simEncryptBtn').disabled = false;
      toast('Real student_records.pdf loaded for the demonstration.');
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      setLoading(button, false);
    }
  }

  async function simEncrypt() {
    if (!state.sim.file) return;
    const button = $('#simEncryptBtn');
    setLoading(button, true, 'Encrypting…');
    try {
      const keyBytes = crypto.getRandomValues(new Uint8Array(32));
      const key = b64url(keyBytes);
      const response = await postFile('/api/encrypt', state.sim.file, key);
      if (!response.ok) throw new Error(await errorMessage(response, 'Encryption failed.'));
      const buffer = await response.arrayBuffer();
      const meta = parseContainer(buffer);
      state.sim.key = key;
      state.sim.container = buffer;
      state.sim.meta = meta;

      const nonceHex = Array.from(meta.nonce).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
      $('#simEncryptOutput').innerHTML = `AES-256-GCM processed ${fmtBytes(meta.plaintextSize)} of real PDF bytes.<div class="kv"><code>KEY •••••••••••••••• (256-bit)</code><code>NONCE ${esc(nonceHex)}</code><code>TAG ${esc(Array.from(meta.tag).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase())}</code></div>The header (format, filename, nonce, length) is authenticated as associated data.`;
      setSimStage(2, 'done');
      setSimStage(3, 'active');
      $('#simCipherBtn').disabled = false;
      $('#simCorrectBtn').disabled = false;
      $('#simWrongBtn').disabled = false;

      stats.encrypted += 1;
      stats.bytes += meta.plaintextSize;
      logActivity('encrypt', 'Scenario file encrypted', 'student_records.pdf · AES-256-GCM demo');
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      setLoading(button, false);
    }
  }

  function simShowCipher() {
    if (!state.sim.meta) return;
    const meta = state.sim.meta;
    $('#simPlainSize').textContent = fmtBytes(meta.plaintextSize);
    $('#simCipherSize').textContent = fmtBytes(meta.ciphertextSize + 16);
    $('#simPlainBar').style.width = '100%';
    $('#simCipherBar').style.width = `${Math.min(100, ((meta.ciphertextSize + 16) / Math.max(1, meta.plaintextSize)) * 100)}%`;
    $('#simHexDump').textContent = hexDump(new Uint8Array(meta.ciphertext), 96);
    setSimStage(3, 'done');
    setSimStage(4, 'active');
    $('#simStoreBtn').disabled = false;
  }

  function simStore() {
    if (!state.sim.meta) return;
    const meta = state.sim.meta;
    $('#simStorageVisual').innerHTML = `<svg class="icon"><use href="#i-database"></use></svg><div><strong>student_records.pdf.fxenc</strong>${fmtBytes(meta.containerSize)} stored · ciphertext + nonce + tag + filename<br>No plaintext and no secret key are part of this artifact.</div>`;
    $('#simDownloadStored').hidden = false;
    setSimStage(4, 'done');
    setSimStage(5, 'active');
  }

  function wrongKey(key) {
    let candidate;
    do { candidate = b64url(crypto.getRandomValues(new Uint8Array(32))); } while (candidate === key);
    return candidate;
  }

  async function simVerify(correct) {
    if (!state.sim.container || !state.sim.key) return;
    const button = correct ? $('#simCorrectBtn') : $('#simWrongBtn');
    setLoading(button, true, 'Verifying…');
    const tagHex = Array.from(state.sim.meta.tag).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    $('#simExpectedTag').textContent = tagHex;
    try {
      const containerFile = new File([state.sim.container], 'student_records.pdf.fxenc');
      const keyToUse = correct ? state.sim.key : wrongKey(state.sim.key);
      const response = await postFile('/api/decrypt', containerFile, keyToUse);
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        $('#simComputedTag').textContent = 'TAG MISMATCH';
        $('#simAuthMessage').className = 'sim-message bad';
        $('#simAuthMessage').textContent = data.message || 'Authentication Failed: The supplied key is incorrect or the encrypted file has been modified.';
        setSimStage(5, 'failed');
        stats.failed += 1;
        logActivity('fail', 'Scenario authentication failed', 'Wrong key rejected — no plaintext released');
        toast('Authentication failed as expected for the wrong key.', 'error');
        return;
      }
      const buffer = await response.arrayBuffer();
      const hash = await sha256Hex(buffer);
      state.sim.plaintext = buffer;
      $('#simComputedTag').textContent = 'VERIFIED — MATCHES STORED TAG';
      $('#simAuthMessage').className = 'sim-message ok';
      $('#simAuthMessage').textContent = 'Authentication succeeded. GCM verified the tag before releasing any plaintext.';
      setSimStage(5, 'done');
      setSimStage(6, 'active');
      $('#simRestoreBtn').disabled = false;

      const identical = hash === state.sim.hash;
      $('#simHashCheck').className = `sim-message ${identical ? 'ok' : 'bad'}`;
      $('#simHashCheck').textContent = identical
        ? `Byte-for-byte match confirmed. Restored SHA-256: ${hash}`
        : 'The restored bytes differ from the original — this should not happen.';
      $('#simRestoreVisual').innerHTML = `<svg class="icon"><use href="#i-file"></use></svg><div><strong>student_records.pdf</strong>${fmtBytes(buffer.byteLength)} · original PDF recovered · ${identical ? 'SHA-256 matches original' : 'hash mismatch'}</div>`;

      stats.decrypted += 1;
      logActivity('decrypt', 'Scenario file restored', 'student_records.pdf · tag verified · byte-exact');
      toast('Correct key accepted. Original PDF recovered.');
    } catch (error) {
      $('#simAuthMessage').className = 'sim-message bad';
      $('#simAuthMessage').textContent = error.message;
      setSimStage(5, 'failed');
    } finally {
      setLoading(button, false);
    }
  }

  async function runFullDemo() {
    if (state.sim.running) return;
    state.sim.running = true;
    const button = $('#simRunAll');
    setLoading(button, true, 'Running demonstration…');
    try {
      if (!state.sim.file) await simLoad();
      await delay(350);
      await simEncrypt();
      await delay(350);
      simShowCipher();
      await delay(350);
      simStore();
      await delay(350);
      await simVerify(false);  // show that a wrong key is rejected
      await delay(550);
      await simVerify(true);   // then show the authorized user succeeding
      setSimStage(6, 'done');
      toast('Full AES-256-GCM demonstration complete.');
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      setLoading(button, false);
      state.sim.running = false;
    }
  }

  // ---------------------------------------------------------------------------
  // Wiring
  // ---------------------------------------------------------------------------

  function wireDropzone(zoneId, inputId, handler) {
    const zone = $(`#${zoneId}`);
    const input = $(`#${inputId}`);
    zone.addEventListener('click', (event) => {
      if (event.target.closest('button')) return;
      input.click();
    });
    ['dragenter', 'dragover'].forEach((type) => zone.addEventListener(type, (event) => {
      event.preventDefault(); zone.classList.add('drag');
    }));
    ['dragleave', 'drop'].forEach((type) => zone.addEventListener(type, (event) => {
      event.preventDefault(); zone.classList.remove('drag');
    }));
    zone.addEventListener('drop', (event) => {
      const file = event.dataTransfer.files && event.dataTransfer.files[0];
      if (file) handler(file);
    });
    input.addEventListener('change', () => {
      if (input.files[0]) handler(input.files[0]);
      input.value = '';
    });
  }

  function init() {
    $$('.nav-item').forEach((item) => item.addEventListener('click', () => setView(item.dataset.view)));
    $$('[data-goto]').forEach((item) => item.addEventListener('click', () => setView(item.dataset.goto)));
    $('#navToggle').addEventListener('click', () => $('#sidebar').classList.toggle('nav-open'));

    wireDropzone('encryptDrop', 'encryptFileInput', setEncryptFile);
    $('#encryptBrowse').addEventListener('click', () => $('#encryptFileInput').click());
    $('#encryptRemoveFile').addEventListener('click', () => {
      state.encryptFile = null;
      state.encryptResult = null;
      $('#encryptFileCard').hidden = true;
      $('#encryptResult').hidden = true;
      setStep('encryptStepper', 1);
      updateEncryptButton();
    });
    $('#generateKeyBtn').addEventListener('click', generateKey);
    $('#toggleKey').addEventListener('click', toggleReveal);
    $('#copyKey').addEventListener('click', async () => {
      if (!state.key) return;
      try { await navigator.clipboard.writeText(state.key); toast('Key copied to clipboard.'); }
      catch (_) { toast('Clipboard unavailable — use Export .key instead.', 'error'); }
    });
    $('#downloadKey').addEventListener('click', exportKey);
    $('#downloadKeyAgain').addEventListener('click', exportKey);
    $('#encryptBtn').addEventListener('click', doEncrypt);
    $('#downloadEncrypted').addEventListener('click', () => {
      if (!state.encryptResult) return;
      downloadBlob(state.encryptResult.buffer, `${safeName(state.encryptResult.name)}.fxenc`);
      toast('Encrypted container downloaded.');
    });

    wireDropzone('decryptDrop', 'decryptFileInput', setDecryptFile);
    $('#decryptBrowse').addEventListener('click', () => $('#decryptFileInput').click());
    $('#decryptRemoveFile').addEventListener('click', () => {
      state.decryptFile = null;
      state.decryptResult = null;
      $('#decryptFileCard').hidden = true;
      $('#inspectCard').hidden = true;
      $('#decryptResult').hidden = true;
      $('#decryptMessage').innerHTML = '';
      setStep('decryptStepper', 1);
      updateDecryptButton();
    });
    $('#decryptKeyInput').addEventListener('input', updateDecryptButton);
    $('#toggleDecryptKey').addEventListener('click', () => {
      const input = $('#decryptKeyInput');
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      $('#toggleDecryptKey').innerHTML = `<svg class="icon"><use href="#i-${show ? 'eye-off' : 'eye'}"></use></svg>`;
    });
    $('#importKeyBtn').addEventListener('click', () => $('#keyFileInput').click());
    $('#keyFileInput').addEventListener('change', async () => {
      const file = $('#keyFileInput').files[0];
      if (!file) return;
      const text = await file.text();
      const key = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).pop() || '';
      $('#decryptKeyInput').value = key;
      updateDecryptButton();
      toast('Key imported from file.');
      $('#keyFileInput').value = '';
    });
    $('#decryptBtn').addEventListener('click', doDecrypt);
    $('#downloadRestored').addEventListener('click', () => {
      if (!state.decryptResult) return;
      downloadBlob(state.decryptResult.buffer, safeName(state.decryptResult.name));
      toast('Restored original file downloaded.');
    });

    $('#simLoadBtn').addEventListener('click', simLoad);
    $('#simEncryptBtn').addEventListener('click', simEncrypt);
    $('#simCipherBtn').addEventListener('click', simShowCipher);
    $('#simStoreBtn').addEventListener('click', simStore);
    $('#simDownloadStored').addEventListener('click', () => {
      if (state.sim.container) downloadBlob(state.sim.container, 'student_records.pdf.fxenc');
    });
    $('#simCorrectBtn').addEventListener('click', () => simVerify(true));
    $('#simWrongBtn').addEventListener('click', () => simVerify(false));
    $('#simRestoreBtn').addEventListener('click', () => {
      if (state.sim.plaintext) downloadBlob(state.sim.plaintext, 'student_records.pdf', 'application/pdf');
      setSimStage(6, 'done');
    });
    $('#simRunAll').addEventListener('click', runFullDemo);

    renderDashboard();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
