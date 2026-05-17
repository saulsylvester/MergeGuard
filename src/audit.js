import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

export async function createAuditRecord({ auditDir, result, payload = {}, files = [] }) {
  const directory = resolve(auditDir);
  await mkdir(directory, { recursive: true });

  const repository = result.repository?.fullName || payload.repository?.full_name || 'local/repository';
  const pullNumber = result.pullRequest?.number || payload.pull_request?.number || 'manual';
  const sha = result.pullRequest?.headSha || payload.pull_request?.head?.sha || 'local';
  const timestamp = new Date().toISOString();
  const id = safeId(`${repository}-pr-${pullNumber}-${String(sha).slice(0, 12)}-${timestamp.slice(0, 10)}`);
  const record = {
    schema_version: 'mergeguard.audit.v1',
    id,
    generated_at: timestamp,
    repository: result.repository,
    pull_request: result.pullRequest,
    actor: payload.sender?.login || payload.pull_request?.user?.login || 'unknown',
    risk: result.risk,
    risk_score: result.score,
    touched_domains: result.touchedDomains,
    findings: result.findings,
    required_reviewer_evidence: result.requiredReviewerEvidence,
    suggested_tests: result.suggestedTests,
    audit_summary: result.auditSummary,
    service_matches: result.serviceMatches,
    control_matches: result.controlMatches,
    changed_files: result.changedFiles,
    source_files: files.map((file) => ({
      filename: file.filename,
      status: file.status || 'modified',
      additions: Number(file.additions || 0),
      deletions: Number(file.deletions || 0)
    }))
  };

  const path = join(directory, `${id}.json`);
  await writeFile(path, `${JSON.stringify(record, null, 2)}\n`, 'utf8');

  return {
    ...record,
    path
  };
}

export async function listAuditRecords(auditDir) {
  const directory = resolve(auditDir);
  await mkdir(directory, { recursive: true });

  const entries = await readdir(directory, { withFileTypes: true });
  const records = [];

  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    const path = join(directory, entry.name);
    const text = await readFile(path, 'utf8');
    const record = JSON.parse(text);
    records.push({
      id: record.id,
      generated_at: record.generated_at,
      repository: record.repository?.fullName,
      pull_request: record.pull_request?.number,
      risk: record.risk,
      risk_score: record.risk_score,
      touched_domains: record.touched_domains,
      audit_summary: record.audit_summary
    });
  }

  return records.sort((left, right) => String(right.generated_at).localeCompare(String(left.generated_at)));
}

export async function readAuditRecord(auditDir, id) {
  const path = join(resolve(auditDir), `${safeId(id)}.json`);
  const text = await readFile(path, 'utf8');
  return JSON.parse(text);
}

function safeId(value) {
  return String(value)
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
}
