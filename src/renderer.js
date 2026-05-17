export const COMMENT_MARKER = '<!-- mergeguard:risk-comment -->';

export function renderPullRequestComment(result) {
  return `${COMMENT_MARKER}
## MergeGuard Change Control

Change Risk: ${result.risk}

Touched domains:
${renderList(result.touchedDomains)}

Detected risks:
${renderList(result.detectedRisks)}

Required reviewer evidence:
${renderList(result.requiredReviewerEvidence)}

Suggested tests:
${renderList(result.suggestedTests)}

Audit summary:
${result.auditSummary}

${renderAuditDetails(result)}
`;
}

export function renderCheckOutput(result, { blocking = false } = {}) {
  const conclusion = checkConclusion(result.risk, blocking);
  const action = conclusion === 'failure'
    ? 'Merge blocked until required evidence is provided.'
    : result.risk === 'HIGH' || result.risk === 'CRITICAL'
      ? 'High-risk change flagged for reviewer evidence.'
      : 'No blocking risk detected.';

  return {
    name: 'MergeGuard Risk Gate',
    conclusion,
    title: `MergeGuard risk: ${result.risk}`,
    summary: `${action} ${result.auditSummary}`,
    text: renderPullRequestComment(result)
  };
}

export function checkConclusion(risk, blocking = false) {
  if (blocking && ['HIGH', 'CRITICAL'].includes(risk)) return 'failure';
  if (['HIGH', 'CRITICAL'].includes(risk)) return 'neutral';
  return 'success';
}

function renderList(items) {
  if (!items || !items.length) return '- None detected';
  return items.map((item) => `- ${item}`).join('\n');
}

function renderAuditDetails(result) {
  const auditId = result.audit?.id || 'pending';
  const score = Number.isFinite(result.score) ? result.score : 'n/a';

  return `<details>
<summary>Audit metadata</summary>

- Audit record: ${auditId}
- Risk score: ${score}
- Changed files: ${result.changedFiles?.length || 0}
- Services matched: ${(result.serviceMatches || []).map((service) => service.name).join(', ') || 'none'}
- Controls matched: ${(result.controlMatches || []).map((control) => control.name).join(', ') || 'none'}

</details>`;
}
