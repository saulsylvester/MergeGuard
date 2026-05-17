import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

import { parseMergeGuardPolicy } from '../src/policy.js';
import { renderPullRequestComment, checkConclusion } from '../src/renderer.js';
import { analyzePullRequest } from '../src/risk-engine.js';

test('classifies risky fintech PRs and produces audit-ready evidence', async () => {
  const payload = JSON.parse(await readFile(new URL('../examples/fixture-pr.json', import.meta.url), 'utf8'));
  const policyText = await readFile(new URL('../examples/.mergeguard.yml', import.meta.url), 'utf8');
  const policy = parseMergeGuardPolicy(policyText);
  const result = analyzePullRequest({
    files: payload.files,
    policy,
    pullRequest: payload.pull_request,
    repository: payload.repository
  });

  assert.equal(result.risk, 'HIGH');
  assert.match(result.touchedDomains.join('\n'), /payments-api/);
  assert.match(result.touchedDomains.join('\n'), /customer PII/);
  assert.match(result.detectedRisks.join('\n'), /Changes retry behaviour for payment capture/);
  assert.match(result.detectedRisks.join('\n'), /Modifies idempotency key construction/);
  assert.match(result.detectedRisks.join('\n'), /No migration rollback detected/);
  assert.match(result.requiredReviewerEvidence.join('\n'), /Payments domain owner approval/);
  assert.match(result.requiredReviewerEvidence.join('\n'), /Data protection review/);
  assert.match(result.suggestedTests.join('\n'), /Duplicate webhook delivery/);
  assert.match(result.auditSummary, /payment capture flow/);
});

test('renders PR comments and blocking check conclusions', async () => {
  const payload = JSON.parse(await readFile(new URL('../examples/fixture-pr.json', import.meta.url), 'utf8'));
  const policyText = await readFile(new URL('../examples/.mergeguard.yml', import.meta.url), 'utf8');
  const result = analyzePullRequest({
    files: payload.files,
    policy: parseMergeGuardPolicy(policyText),
    pullRequest: payload.pull_request,
    repository: payload.repository
  });
  const comment = renderPullRequestComment({ ...result, audit: { id: 'audit-1' } });

  assert.match(comment, /Change Risk: HIGH/);
  assert.match(comment, /Required reviewer evidence:/);
  assert.equal(checkConclusion(result.risk, false), 'neutral');
  assert.equal(checkConclusion(result.risk, true), 'failure');
});
