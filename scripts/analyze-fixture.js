import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { createAuditRecord } from '../src/audit.js';
import { loadConfig, loadEnvFile } from '../src/config.js';
import { parseMergeGuardPolicy } from '../src/policy.js';
import { renderCheckOutput, renderPullRequestComment } from '../src/renderer.js';
import { analyzePullRequest } from '../src/risk-engine.js';

loadEnvFile();

const [fixturePath = 'examples/fixture-pr.json', policyPath = 'examples/.mergeguard.yml'] = process.argv.slice(2);
const config = loadConfig();
const payload = JSON.parse(await readFile(resolve(fixturePath), 'utf8'));
const policyText = await readFile(resolve(policyPath), 'utf8');
const policy = parseMergeGuardPolicy(policyText);
const result = analyzePullRequest({
  files: payload.files,
  policy,
  pullRequest: payload.pull_request,
  repository: payload.repository
});
const audit = await createAuditRecord({
  auditDir: config.auditDir,
  result,
  payload,
  files: payload.files
});
const hydrated = {
  ...result,
  audit: {
    id: audit.id,
    path: audit.path,
    generated_at: audit.generated_at
  }
};

console.log(renderPullRequestComment(hydrated));
console.log('\nCheck run preview:');
console.log(JSON.stringify(renderCheckOutput(hydrated, { blocking: config.blocking }), null, 2));
