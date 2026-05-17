const recordsElement = document.querySelector('#records');
const refreshButton = document.querySelector('#refresh');

async function loadRecords() {
  recordsElement.innerHTML = '<div class="empty">Loading audit records...</div>';

  const response = await fetch('/api/audit');
  const payload = await response.json();
  const records = payload.records || [];

  if (!records.length) {
    recordsElement.innerHTML = '<div class="empty">No audit records yet. Run <code>npm run analyze:fixture</code> or POST to <code>/api/analyze</code>.</div>';
    return;
  }

  recordsElement.innerHTML = records.map(renderRecord).join('');
}

function renderRecord(record) {
  const risk = String(record.risk || 'LOW').toLowerCase();
  const repo = record.repository || 'local/repository';
  const pr = record.pull_request ? `#${record.pull_request}` : 'manual';
  const domains = (record.touched_domains || []).slice(0, 4).join(', ') || 'No high-risk domains';

  return `
    <article class="record">
      <div>
        <h3>${escapeHtml(repo)} ${escapeHtml(pr)}</h3>
        <p>${escapeHtml(record.audit_summary || 'No summary generated.')}</p>
        <p><strong>Domains:</strong> ${escapeHtml(domains)}</p>
      </div>
      <span class="pill ${risk}">${escapeHtml(record.risk || 'LOW')}</span>
    </article>
  `;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

refreshButton.addEventListener('click', loadRecords);
loadRecords().catch((error) => {
  recordsElement.innerHTML = `<div class="empty">Could not load records: ${escapeHtml(error.message)}</div>`;
});
