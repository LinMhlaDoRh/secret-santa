import { decodeBase64Url, decryptEnvelope, verifyCommitment } from './crypto-envelope.mjs';

const views = {
  loading: document.getElementById('view-loading'),
  error: document.getElementById('view-error'),
  stage: document.getElementById('view-stage'),
  verify: document.getElementById('view-verify'),
};

const flipCard = document.getElementById('flip-card');
const faceFront = document.getElementById('view-sealed');
const faceBack = document.getElementById('view-revealed');
const btnUnseal = document.getElementById('btn-unseal');
const btnReseal = document.getElementById('btn-reseal');
const matchBox = document.getElementById('match-box');

let currentStorageKey = null;
let hasRevealedOnce = false;
let isAnimating = false;

function showTopView(name) {
  for (const [key, el] of Object.entries(views)) {
    el.classList.toggle('hidden', key !== name);
  }
}

function showError(title, message) {
  document.getElementById('error-title').textContent = title;
  document.getElementById('error-message').textContent = message;
  showTopView('error');
}

function readRevealedFlag(key) {
  if (!key) return false;
  try {
    return window.localStorage.getItem(key) === '1';
  } catch {
    return false;
  }
}

function writeRevealedFlag(key) {
  if (!key) return;
  try {
    window.localStorage.setItem(key, '1');
  } catch {
    // Ignore storage errors in strict private browsing
  }
}

async function computeTokenKey(token) {
  try {
    const digest = new Uint8Array(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token))
    );
    const hex = Array.from(digest.slice(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
    return `ss_revealed_${hex}`;
  } catch {
    return null;
  }
}

function setCardState(revealed, animated) {
  flipCard.classList.toggle('animate-flip', animated);
  flipCard.classList.toggle('instant-flip', !animated);
  flipCard.classList.toggle('is-revealed', revealed);
  faceFront.setAttribute('aria-hidden', revealed ? 'true' : 'false');
  faceBack.setAttribute('aria-hidden', revealed ? 'false' : 'true');
  btnUnseal.disabled = revealed;
  btnReseal.disabled = !revealed;
}

function renderEnvelope(data) {
  document.getElementById('sealed-person').textContent = `Hi ${data.g} (#${data.s})`;
  document.getElementById('reveal-intro').textContent = `Hi ${data.g} (#${data.s}), you're gifting:`;
  document.getElementById('reveal-target-slot').textContent = `BOX #${data.t}`;
  document.getElementById('reveal-receiver').textContent = data.r;

  btnUnseal.classList.remove('is-cracking');
  matchBox.classList.remove('dramatic-reveal');
  setCardState(false, false);
  showTopView('stage');
}

btnUnseal.addEventListener('click', () => {
  if (isAnimating) return;

  const prefersReduced =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // After the very first reveal, switch cleanly without replaying the anticipation sequence
  if (hasRevealedOnce || prefersReduced) {
    matchBox.classList.remove('dramatic-reveal');
    setCardState(true, false);
    return;
  }

  // First-time authored reveal sequence:
  // 1) Wax seal tension & crack (380ms) -> 2) 3D card flip -> 3) Name focus-unveil + gold sheen
  isAnimating = true;
  hasRevealedOnce = true;
  writeRevealedFlag(currentStorageKey);

  btnUnseal.classList.add('is-cracking');
  window.setTimeout(() => {
    matchBox.classList.add('dramatic-reveal');
    setCardState(true, true);
    window.setTimeout(() => {
      btnUnseal.classList.remove('is-cracking');
      isAnimating = false;
    }, 1050);
  }, 360);
});

btnReseal.addEventListener('click', () => {
  if (isAnimating) return;
  matchBox.classList.remove('dramatic-reveal');
  setCardState(false, false);
});

async function boot() {
  const rawHash = window.location.hash.startsWith('#')
    ? window.location.hash.slice(1).trim()
    : '';

  if (!rawHash) {
    showError('No link found', 'Open your personal Secret Santa link from WhatsApp.');
    return;
  }

  if (rawHash.startsWith('verify=')) {
    try {
      const encoded = rawHash.slice('verify='.length);
      const canonical = new TextDecoder('utf-8', { fatal: true }).decode(decodeBase64Url(encoded));
      const result = await verifyCommitment(canonical, 'IGNORED');
      document.getElementById('verify-status').textContent = 'Draw Proof';
      document.getElementById('verify-code').textContent = `Code: ${result.proofCode}`;
      document.getElementById('verify-details').textContent =
        `${canonical}\n\nSHA-256: ${result.fullHash}`;
      showTopView('verify');
    } catch (err) {
      showError('Invalid proof link', err instanceof Error ? err.message : 'Could not verify proof.');
    }
    return;
  }

  try {
    const payload = await decryptEnvelope(rawHash);
    currentStorageKey = await computeTokenKey(rawHash);
    hasRevealedOnce = readRevealedFlag(currentStorageKey);
    renderEnvelope(payload);
  } catch (err) {
    showError(
      'Invalid link',
      err instanceof Error ? err.message : 'Ask your organizer to resend your full link.'
    );
  }
}

window.addEventListener('hashchange', boot);
boot();
