import { decodeBase64Url, decryptEnvelope, verifyCommitment } from './crypto-envelope.mjs';

const views = {
  loading: document.getElementById('view-loading'),
  error: document.getElementById('view-error'),
  sealed: document.getElementById('view-sealed'),
  revealed: document.getElementById('view-revealed'),
  verify: document.getElementById('view-verify'),
};

function showView(name) {
  for (const [key, el] of Object.entries(views)) {
    el.classList.toggle('hidden', key !== name);
  }
}

function showError(title, message) {
  document.getElementById('error-title').textContent = title;
  document.getElementById('error-message').textContent = message;
  showView('error');
}

function renderEnvelope(data) {
  document.getElementById('sealed-event').textContent = data.e;
  document.getElementById('sealed-slot').textContent = `#${data.s}`;
  document.getElementById('sealed-giver').textContent = data.g;
  document.getElementById('sealed-budget').textContent = `Budget: ${data.b}`;
  document.getElementById('sealed-date').textContent = `Date: ${data.d}`;
  document.getElementById('sealed-proof').textContent = data.p;

  document.getElementById('reveal-event').textContent = data.e;
  document.getElementById('reveal-giver').textContent = data.g;
  document.getElementById('reveal-slot').textContent = `#${data.s}`;
  document.getElementById('reveal-target-slot').textContent = `BOX #${data.t}`;
  document.getElementById('reveal-receiver').textContent = data.r;
  document.getElementById('reveal-budget').textContent = `Budget: ${data.b}`;
  document.getElementById('reveal-date').textContent = `Date: ${data.d}`;
  document.getElementById('reveal-proof').textContent = data.p;

  showView('sealed');
}

document.getElementById('btn-unseal').addEventListener('click', () => {
  showView('revealed');
});

document.getElementById('btn-reseal').addEventListener('click', () => {
  showView('sealed');
});

async function boot() {
  const rawHash = window.location.hash.startsWith('#')
    ? window.location.hash.slice(1).trim()
    : '';

  if (!rawHash) {
    showError(
      'No Envelope Found',
      'Open the personal Secret Santa link sent to you on WhatsApp to reveal your match.'
    );
    return;
  }

  if (rawHash.startsWith('verify=')) {
    try {
      const encoded = rawHash.slice('verify='.length);
      const canonical = new TextDecoder('utf-8', { fatal: true }).decode(decodeBase64Url(encoded));
      const result = await verifyCommitment(canonical, 'IGNORED');
      document.getElementById('verify-status').textContent = 'Draw Proof Computed';
      document.getElementById('verify-code').textContent = result.proofCode;
      document.getElementById('verify-details').textContent =
        `Canonical Record:\n${canonical}\n\nSHA-256:\n${result.fullHash}`;
      showView('verify');
    } catch (err) {
      showError('Invalid Proof Link', err instanceof Error ? err.message : 'Could not verify proof.');
    }
    return;
  }

  try {
    const payload = await decryptEnvelope(rawHash);
    renderEnvelope(payload);
  } catch (err) {
    showError(
      'Could Not Open Envelope',
      err instanceof Error ? err.message : 'This envelope link is invalid or incomplete.'
    );
  }
}

window.addEventListener('hashchange', boot);
boot();
