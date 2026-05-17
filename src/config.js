import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

export function loadEnvFile(path = '.env', env = process.env) {
  let text = '';
  try {
    text = readFileSync(resolve(path), 'utf8');
  } catch {
    return env;
  }

  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const separator = trimmed.indexOf('=');
    if (separator === -1) continue;

    const key = trimmed.slice(0, separator).trim();
    let value = trimmed.slice(separator + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (env[key] === undefined) env[key] = value;
  }

  return env;
}

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}

function readPrivateKey(env) {
  if (env.GITHUB_PRIVATE_KEY) {
    return env.GITHUB_PRIVATE_KEY.replace(/\\n/g, '\n');
  }

  if (env.GITHUB_PRIVATE_KEY_PATH) {
    try {
      return readFileSync(resolve(env.GITHUB_PRIVATE_KEY_PATH), 'utf8');
    } catch {
      return '';
    }
  }

  return '';
}

export function loadConfig(env = process.env) {
  const privateKey = readPrivateKey(env);

  return {
    port: Number(env.PORT || 8080),
    webhookSecret: env.MERGEGUARD_WEBHOOK_SECRET || '',
    auditDir: env.MERGEGUARD_AUDIT_DIR || './audit',
    dataDir: env.MERGEGUARD_DATA_DIR || './data',
    blocking: parseBoolean(env.MERGEGUARD_BLOCKING, false),
    debug: parseBoolean(env.MERGEGUARD_DEBUG, false),
    checkName: env.MERGEGUARD_CHECK_NAME || 'MergeGuard Risk Gate',
    github: {
      appId: env.GITHUB_APP_ID || '',
      privateKey,
      apiBaseUrl: env.GITHUB_API_BASE_URL || 'https://api.github.com'
    }
  };
}

export function isGitHubConfigured(config) {
  return Boolean(config.github.appId && config.github.privateKey);
}
