import { createSign } from 'node:crypto';

function base64Url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

export class GitHubAppClient {
  constructor({ appId, privateKey, apiBaseUrl = 'https://api.github.com', userAgent = 'mergeguard-mvp' } = {}) {
    this.appId = appId;
    this.privateKey = privateKey;
    this.apiBaseUrl = apiBaseUrl.replace(/\/$/, '');
    this.userAgent = userAgent;
    this.installationTokenCache = new Map();
  }

  isConfigured() {
    return Boolean(this.appId && this.privateKey);
  }

  createJwt() {
    if (!this.isConfigured()) {
      throw new Error('GitHub App credentials are not configured.');
    }

    const now = Math.floor(Date.now() / 1000);
    const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const payload = base64Url(JSON.stringify({
      iat: now - 60,
      exp: now + 9 * 60,
      iss: this.appId
    }));
    const unsigned = `${header}.${payload}`;
    const signer = createSign('RSA-SHA256');
    signer.update(unsigned);
    const signature = signer
      .sign(this.privateKey, 'base64')
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');

    return `${unsigned}.${signature}`;
  }

  async getInstallationToken(installationId) {
    const cached = this.installationTokenCache.get(String(installationId));
    if (cached && cached.expiresAt > Date.now() + 60_000) {
      return cached.token;
    }

    const response = await this.request(`/app/installations/${installationId}/access_tokens`, {
      method: 'POST',
      token: this.createJwt()
    });

    const expiresAt = new Date(response.expires_at).getTime();
    this.installationTokenCache.set(String(installationId), {
      token: response.token,
      expiresAt
    });

    return response.token;
  }

  async getPullRequestFiles({ owner, repo, pullNumber, token }) {
    const files = [];
    let page = 1;

    while (page <= 30) {
      const batch = await this.request(
        `/repos/${owner}/${repo}/pulls/${pullNumber}/files?per_page=100&page=${page}`,
        { token }
      );

      files.push(...batch);
      if (batch.length < 100) break;
      page += 1;
    }

    return files;
  }

  async getRepositoryFile({ owner, repo, path, ref, token }) {
    const encodedPath = path.split('/').map(encodeURIComponent).join('/');
    try {
      const response = await this.request(
        `/repos/${owner}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`,
        { token }
      );

      if (!response.content) return null;
      return Buffer.from(response.content, response.encoding || 'base64').toString('utf8');
    } catch (error) {
      if (error.status === 404) return null;
      throw error;
    }
  }

  async findPolicy({ owner, repo, ref, token }) {
    for (const path of ['.mergeguard.yml', '.mergeguard.yaml']) {
      const text = await this.getRepositoryFile({ owner, repo, path, ref, token });
      if (text) return { path, text };
    }

    return { path: 'default-policy', text: '' };
  }

  async upsertPullRequestComment({ owner, repo, issueNumber, marker, body, token }) {
    const existing = await this.findExistingComment({ owner, repo, issueNumber, marker, token });

    if (existing) {
      return this.request(`/repos/${owner}/${repo}/issues/comments/${existing.id}`, {
        method: 'PATCH',
        token,
        body: { body }
      });
    }

    return this.request(`/repos/${owner}/${repo}/issues/${issueNumber}/comments`, {
      method: 'POST',
      token,
      body: { body }
    });
  }

  async findExistingComment({ owner, repo, issueNumber, marker, token }) {
    let page = 1;

    while (page <= 10) {
      const comments = await this.request(
        `/repos/${owner}/${repo}/issues/${issueNumber}/comments?per_page=100&page=${page}`,
        { token }
      );

      const found = comments.find((comment) => comment.body?.includes(marker));
      if (found) return found;
      if (comments.length < 100) break;
      page += 1;
    }

    return null;
  }

  async createCheckRun({ owner, repo, headSha, name, conclusion, title, summary, text, token }) {
    return this.request(`/repos/${owner}/${repo}/check-runs`, {
      method: 'POST',
      token,
      body: {
        name,
        head_sha: headSha,
        status: 'completed',
        conclusion,
        completed_at: new Date().toISOString(),
        output: {
          title,
          summary: summary.slice(0, 65_535),
          text: text.slice(0, 65_535)
        }
      }
    });
  }

  async request(path, { method = 'GET', token, body, headers = {} } = {}) {
    const requestHeaders = {
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
      'User-Agent': this.userAgent,
      'X-GitHub-Api-Version': '2022-11-28',
      ...headers
    };
    if (token) requestHeaders.Authorization = `Bearer ${token}`;

    const response = await fetch(`${this.apiBaseUrl}${path}`, {
      method,
      headers: requestHeaders,
      body: body ? JSON.stringify(body) : undefined
    });

    const text = await response.text();
    const payload = text ? safeJson(text) : null;

    if (!response.ok) {
      const error = new Error(payload?.message || `GitHub API request failed with ${response.status}`);
      error.status = response.status;
      error.payload = payload;
      throw error;
    }

    return payload;
  }
}

function safeJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return { message: text };
  }
}
