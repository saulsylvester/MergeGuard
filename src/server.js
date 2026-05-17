import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { createAuditRecord, listAuditRecords, readAuditRecord } from './audit.js';
import { loadConfig, loadEnvFile } from './config.js';
import { GitHubAppClient } from './github/client.js';
import { isPullRequestActionSupported, verifyGitHubSignature } from './github/webhook.js';
import { parseMergeGuardPolicy } from './policy.js';
import { renderCheckOutput, renderPullRequestComment, COMMENT_MARKER } from './renderer.js';
import { analyzePullRequest } from './risk-engine.js';

const PUBLIC_DIR = resolve('public');

export function createMergeGuardServer({ config = loadConfig(), githubClient = new GitHubAppClient(config.github) } = {}) {
  return createServer(async (request, response) => {
    try {
      await routeRequest({ request, response, config, githubClient });
    } catch (error) {
      logError(config, error);
      sendJson(response, 500, {
        error: 'internal_error',
        message: config.debug ? error.message : 'Something went wrong while processing the request.'
      });
    }
  });
}

async function routeRequest({ request, response, config, githubClient }) {
  const url = new URL(request.url, `http://${request.headers.host || 'localhost'}`);

  if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/dashboard')) {
    return servePublicFile(response, 'index.html');
  }

  if (request.method === 'GET' && ['/app.css', '/app.js'].includes(url.pathname)) {
    return servePublicFile(response, url.pathname.slice(1));
  }

  if (request.method === 'GET' && url.pathname === '/healthz') {
    return sendJson(response, 200, { ok: true, service: 'mergeguard' });
  }

  if (request.method === 'GET' && url.pathname === '/api/audit') {
    const records = await listAuditRecords(config.auditDir);
    return sendJson(response, 200, { records });
  }

  if (request.method === 'GET' && url.pathname.startsWith('/api/audit/')) {
    const id = decodeURIComponent(url.pathname.slice('/api/audit/'.length));
    const record = await readAuditRecord(config.auditDir, id);
    return sendJson(response, 200, record);
  }

  if (request.method === 'POST' && url.pathname === '/api/analyze') {
    const payload = await readJsonBody(request);
    const result = await analyzeManualPayload({ payload, config });
    return sendJson(response, 200, result);
  }

  if (request.method === 'POST' && url.pathname === '/webhooks/github') {
    const body = await readBody(request);
    return handleGitHubWebhook({ request, response, body, config, githubClient });
  }

  sendJson(response, 404, { error: 'not_found' });
}

export async function analyzeManualPayload({ payload, config }) {
  const policyText = await policyTextFromPayload(payload);
  const result = await analyzeAndAudit({
    payload,
    files: payload.files || [],
    policyText,
    policyPath: payload.policy_path || 'request-body',
    config
  });

  return {
    ...result,
    comment: renderPullRequestComment(result),
    check: renderCheckOutput(result, { blocking: config.blocking })
  };
}

async function handleGitHubWebhook({ request, response, body, config, githubClient }) {
  const signature = request.headers['x-hub-signature-256'];
  const event = request.headers['x-github-event'];

  if (!verifyGitHubSignature({ secret: config.webhookSecret, body, signature })) {
    return sendJson(response, 401, { error: 'invalid_signature' });
  }

  const payload = JSON.parse(body.toString('utf8'));

  if (event === 'ping') {
    return sendJson(response, 200, { ok: true, message: 'MergeGuard webhook received ping.' });
  }

  if (event !== 'pull_request') {
    return sendJson(response, 202, { ok: true, ignored: true, reason: `Unsupported event: ${event}` });
  }

  if (!isPullRequestActionSupported(payload.action)) {
    return sendJson(response, 202, { ok: true, ignored: true, reason: `Unsupported pull_request action: ${payload.action}` });
  }

  if (!githubClient.isConfigured() && !payload.files) {
    return sendJson(response, 202, {
      ok: true,
      ignored: true,
      reason: 'GitHub App credentials are not configured, and webhook payload does not include files.'
    });
  }

  const owner = payload.repository.owner.login;
  const repo = payload.repository.name;
  const pullNumber = payload.pull_request.number;
  const headSha = payload.pull_request.head.sha;
  let token = '';
  let files = payload.files || [];
  let policySource = { path: 'request-body', text: '' };

  if (githubClient.isConfigured()) {
    token = await githubClient.getInstallationToken(payload.installation.id);
    files = await githubClient.getPullRequestFiles({ owner, repo, pullNumber, token });
    policySource = await githubClient.findPolicy({ owner, repo, ref: headSha, token });
  }

  const result = await analyzeAndAudit({
    payload,
    files,
    policyText: policySource.text,
    policyPath: policySource.path,
    config
  });

  if (token) {
    const comment = renderPullRequestComment(result);
    const check = renderCheckOutput(result, { blocking: config.blocking });
    await githubClient.upsertPullRequestComment({
      owner,
      repo,
      issueNumber: pullNumber,
      marker: COMMENT_MARKER,
      body: comment,
      token
    });
    await githubClient.createCheckRun({
      owner,
      repo,
      headSha,
      name: config.checkName,
      conclusion: check.conclusion,
      title: check.title,
      summary: check.summary,
      text: check.text,
      token
    });
  }

  return sendJson(response, 202, {
    ok: true,
    risk: result.risk,
    score: result.score,
    audit: result.audit,
    dry_run: !token
  });
}

async function analyzeAndAudit({ payload, files, policyText, policyPath, config }) {
  const policy = typeof policyText === 'object' ? policyText : parseMergeGuardPolicy(policyText);
  const result = analyzePullRequest({
    files,
    policy,
    pullRequest: payload.pull_request || payload.pullRequest || {},
    repository: payload.repository || {}
  });
  const auditRecord = await createAuditRecord({ auditDir: config.auditDir, result, payload, files });

  return {
    ...result,
    policy: {
      path: policyPath
    },
    audit: {
      id: auditRecord.id,
      path: auditRecord.path,
      generated_at: auditRecord.generated_at
    }
  };
}

async function policyTextFromPayload(payload) {
  if (payload.policy_text) return payload.policy_text;
  if (payload.policy) return payload.policy;
  if (payload.policy_path) {
    return readFile(resolve(payload.policy_path), 'utf8');
  }
  return '';
}

async function readJsonBody(request) {
  const body = await readBody(request);
  if (!body.length) return {};
  return JSON.parse(body.toString('utf8'));
}

async function readBody(request) {
  const chunks = [];
  let size = 0;
  const limit = 10 * 1024 * 1024;

  for await (const chunk of request) {
    size += chunk.length;
    if (size > limit) {
      const error = new Error('Request body exceeds 10MB limit.');
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }

  return Buffer.concat(chunks);
}

async function servePublicFile(response, filename) {
  const path = resolve(PUBLIC_DIR, filename);
  if (!path.startsWith(PUBLIC_DIR)) {
    return sendJson(response, 400, { error: 'invalid_asset_path' });
  }

  const content = await readFile(path);
  response.writeHead(200, { 'Content-Type': contentType(filename) });
  response.end(content);
}

function sendJson(response, status, payload) {
  response.writeHead(status, { 'Content-Type': 'application/json' });
  response.end(`${JSON.stringify(payload, null, 2)}\n`);
}

function contentType(filename) {
  const extension = extname(filename);
  if (extension === '.html') return 'text/html; charset=utf-8';
  if (extension === '.css') return 'text/css; charset=utf-8';
  if (extension === '.js') return 'application/javascript; charset=utf-8';
  return 'application/octet-stream';
}

function logError(config, error) {
  if (config.debug) {
    console.error(error);
    return;
  }
  console.error(error.message);
}

function isMainModule() {
  const entry = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : '';
  return import.meta.url === entry;
}

if (isMainModule()) {
  loadEnvFile();
  const config = loadConfig();
  const githubClient = new GitHubAppClient(config.github);
  const server = createMergeGuardServer({ config, githubClient });

  server.listen(config.port, () => {
    console.log(`MergeGuard listening on http://localhost:${config.port}`);
  });
}
