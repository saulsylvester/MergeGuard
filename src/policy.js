export const RISK_CATEGORIES = [
  'payments',
  'ledger',
  'reconciliation',
  'customer_funds',
  'authentication',
  'authorisation',
  'PII',
  'AML_sanctions',
  'credit_decisioning',
  'trading',
  'settlement',
  'third_party_dependency',
  'observability',
  'incident_response',
  'rollback',
  'data_migration'
];

export const DEFAULT_POLICY = Object.freeze({
  services: {
    'payments-api': {
      paths: ['services/payments/**', 'apps/payments/**', '**/payments/**', '**/payment*'],
      risk_level: 'high',
      required_reviewers: ['payments-owner']
    },
    ledger: {
      paths: ['services/ledger/**', '**/ledger/**', '**/posting/**', '**/journal/**'],
      risk_level: 'high',
      required_reviewers: ['finance-control']
    },
    'customer-data': {
      paths: ['**/customer/**', '**/kyc/**', '**/profile/**', '**/identity/**'],
      risk_level: 'high',
      required_reviewers: ['data-protection']
    }
  },
  controls: {
    idempotency: {
      paths: ['**/payment*.ts', '**/capture*.ts', '**/webhook*.ts', '**/*idempot*'],
      required_tests: ['duplicate_webhook_delivery', 'retry_idempotency']
    },
    pii_logging: {
      paths: ['**/logger*', '**/audit*', '**/*log*', '**/capture*.ts'],
      required_reviewers: ['data-protection']
    },
    migration_rollback: {
      paths: ['**/migration*', '**/migrations/**', '**/*.sql'],
      required_tests: ['migration_rollback']
    },
    dependency_change: {
      paths: ['package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'go.mod', 'go.sum', 'pom.xml', 'Gemfile.lock'],
      required_reviewers: ['security']
    }
  }
});

function stripInlineComment(line) {
  let quote = '';
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if ((char === '"' || char === "'") && line[index - 1] !== '\\') {
      quote = quote === char ? '' : char;
    }
    if (char === '#' && !quote) {
      return line.slice(0, index);
    }
  }
  return line;
}

function parseScalar(value) {
  const trimmed = value.trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function emptyPolicy() {
  return {
    services: {},
    controls: {}
  };
}

export function parseMergeGuardPolicy(text) {
  if (!text || !text.trim()) {
    return structuredClone(DEFAULT_POLICY);
  }

  const policy = emptyPolicy();
  let section = '';
  let itemName = '';
  let propertyName = '';

  for (const originalLine of text.split(/\r?\n/)) {
    const line = stripInlineComment(originalLine).replace(/\s+$/, '');
    if (!line.trim()) continue;

    const indent = line.match(/^ */)?.[0].length ?? 0;
    const trimmed = line.trim();

    if (indent === 0 && trimmed.endsWith(':')) {
      section = trimmed.slice(0, -1);
      itemName = '';
      propertyName = '';
      if (!policy[section]) policy[section] = {};
      continue;
    }

    if ((section === 'services' || section === 'controls') && indent === 2 && trimmed.endsWith(':')) {
      itemName = parseScalar(trimmed.slice(0, -1));
      propertyName = '';
      policy[section][itemName] = {};
      continue;
    }

    if ((section === 'services' || section === 'controls') && itemName && indent === 4) {
      const separator = trimmed.indexOf(':');
      if (separator === -1) continue;

      propertyName = trimmed.slice(0, separator).trim();
      const rawValue = trimmed.slice(separator + 1).trim();
      policy[section][itemName][propertyName] = rawValue ? parseScalar(rawValue) : [];
      continue;
    }

    if (
      (section === 'services' || section === 'controls') &&
      itemName &&
      propertyName &&
      indent >= 6 &&
      trimmed.startsWith('- ')
    ) {
      const currentValue = policy[section][itemName][propertyName];
      const list = Array.isArray(currentValue) ? currentValue : [];
      list.push(parseScalar(trimmed.slice(2)));
      policy[section][itemName][propertyName] = list;
    }
  }

  return normalisePolicy(policy);
}

export function normalisePolicy(policy) {
  const normalised = {
    services: {},
    controls: {}
  };

  for (const [name, service] of Object.entries(policy.services || {})) {
    normalised.services[name] = {
      paths: asArray(service.paths),
      risk_level: String(service.risk_level || 'medium').toLowerCase(),
      required_reviewers: asArray(service.required_reviewers)
    };
  }

  for (const [name, control] of Object.entries(policy.controls || {})) {
    normalised.controls[name] = {
      paths: asArray(control.paths),
      required_reviewers: asArray(control.required_reviewers),
      required_tests: asArray(control.required_tests)
    };
  }

  return normalised;
}

function asArray(value) {
  if (!value) return [];
  return Array.isArray(value) ? value.map(String) : [String(value)];
}
