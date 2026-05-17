import test from 'node:test';
import assert from 'node:assert/strict';

import { parseMergeGuardPolicy } from '../src/policy.js';
import { matchesGlob } from '../src/matchers.js';

test('parses MergeGuard service and control policy', () => {
  const policy = parseMergeGuardPolicy(`
services:
  payments-api:
    paths:
      - "services/payments/**"
    risk_level: high
    required_reviewers:
      - payments-owner
      - security

controls:
  idempotency:
    paths:
      - "**/payment*.ts"
      - "**/webhook*.ts"
    required_tests:
      - duplicate_webhook_delivery
`);

  assert.deepEqual(policy.services['payments-api'].paths, ['services/payments/**']);
  assert.equal(policy.services['payments-api'].risk_level, 'high');
  assert.deepEqual(policy.services['payments-api'].required_reviewers, ['payments-owner', 'security']);
  assert.deepEqual(policy.controls.idempotency.required_tests, ['duplicate_webhook_delivery']);
});

test('matches recursive globs used by policy files', () => {
  assert.equal(matchesGlob('services/payments/capture.ts', 'services/payments/**'), true);
  assert.equal(matchesGlob('apps/api/src/payment-capture.ts', '**/payment*.ts'), true);
  assert.equal(matchesGlob('services/payments/migrations/001.sql', '**/*.sql'), true);
  assert.equal(matchesGlob('services/ledger/posting.ts', 'services/payments/**'), false);
});
