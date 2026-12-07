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
  const personHeader = `${data.g} (Number #${data.s})`;
  document.getElementById('sealed-person').textContent = personHeader;
  document.getElementById('reveal-intro').textContent = `${personHeader}, your Secret Santa is:`;
  document.getElementById('reveal-target-slot').textContent = `BOX #${data.t}`;
  document.getElementById('reveal-receiver').textContent = data.r;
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
      'No link found',
      'Open your personal Secret Santa link from WhatsApp.'
    );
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
      showView('verify');
    } catch (err) {
      showError('Invalid proof link', err instanceof Error ? err.message : 'Could not verify proof.');
    }
    return;
  }

  try {
    const payload = await decryptEnvelope(rawHash);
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
