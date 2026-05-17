import { DEFAULT_POLICY, normalisePolicy, RISK_CATEGORIES } from './policy.js';
import { matchesAny } from './matchers.js';

const RISK_VALUE = {
  low: 8,
  medium: 16,
  high: 25,
  critical: 40
};

const CATEGORY_LABELS = {
  payments: 'payments',
  ledger: 'ledger posting path',
  reconciliation: 'payments/reconciliation',
  customer_funds: 'customer funds',
  authentication: 'authentication',
  authorisation: 'authorisation',
  PII: 'customer PII',
  AML_sanctions: 'AML/sanctions',
  credit_decisioning: 'credit decisioning',
  trading: 'trading',
  settlement: 'settlement',
  third_party_dependency: 'third-party API integration',
  observability: 'observability',
  incident_response: 'incident response',
  rollback: 'rollback',
  data_migration: 'data migration'
};

const CATEGORY_WEIGHTS = {
  payments: 14,
  ledger: 16,
  reconciliation: 14,
  customer_funds: 16,
  authentication: 14,
  authorisation: 14,
  PII: 12,
  AML_sanctions: 14,
  credit_decisioning: 14,
  trading: 14,
  settlement: 12,
  third_party_dependency: 8,
  observability: 8,
  incident_response: 8,
  rollback: 8,
  data_migration: 10
};

const CATEGORY_RULES = [
  {
    category: 'payments',
    path: /(payment|payments|capture|refund|charge|webhook|stripe|adyen|checkout|sepa|card|wallet|payout)/i,
    patch: /(payment|capture|refund|charge|stripe|adyen|idempotenc|webhook|payout)/i
  },
  {
    category: 'ledger',
    path: /(ledger|journal|posting|accounting|double[-_]?entry)/i,
    patch: /(ledger|journal|posting|debit|credit|balance)/i
  },
  {
    category: 'reconciliation',
    path: /(reconcil|settlement|payout|balance)/i,
    patch: /(reconcil|settlement|mismatch|payout|balance)/i
  },
  {
    category: 'customer_funds',
    path: /(wallet|custody|funds|deposit|withdrawal|payout)/i,
    patch: /(customer funds|wallet|custody|deposit|withdrawal|payout)/i
  },
  {
    category: 'authentication',
    path: /(auth|oauth|jwt|session|password|mfa|token)/i,
    patch: /(authenticate|oauth|jwt|session|password|mfa|token)/i
  },
  {
    category: 'authorisation',
    path: /(authori[sz]ation|permission|role|rbac|scope|policy|acl)/i,
    patch: /(authori[sz]e|permission|role|rbac|scope|acl)/i
  },
  {
    category: 'PII',
    path: /(customer|pii|kyc|identity|profile|logger|audit|email|phone|address|passport|ssn|dob)/i,
    patch: /(customer|email|phone|address|passport|ssn|dob|date of birth|kyc|pii|personal data)/i
  },
  {
    category: 'AML_sanctions',
    path: /(aml|sanction|screening|pep|kyc|watchlist)/i,
    patch: /(aml|sanction|screening|watchlist|politically exposed|pep)/i
  },
  {
    category: 'credit_decisioning',
    path: /(credit|underwriting|score|affordability|loan|lending)/i,
    patch: /(credit|underwriting|score|affordability|loan|apr|eligibility)/i
  },
  {
    category: 'trading',
    path: /(trade|trading|order|execution|market|portfolio)/i,
    patch: /(trade|order|execution|market|limit order|market order)/i
  },
  {
    category: 'settlement',
    path: /(settlement|clearing|payout)/i,
    patch: /(settlement|clearing|payout|netting)/i
  },
  {
    category: 'third_party_dependency',
    path: /(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|go\.mod|go\.sum|pom\.xml|Gemfile\.lock|requirements\.txt|sdk|client)/i,
    patch: /(stripe|adyen|plaid|checkout|twilio|sendgrid|payment-gateway|sdk|api client|fetch\(|axios|http client)/i
  },
  {
    category: 'observability',
    path: /(logger|logging|metric|metrics|trace|tracing|alert|audit)/i,
    patch: /(logger|log\.|metric|trace|span|alert|audit)/i
  },
  {
    category: 'incident_response',
    path: /(incident|runbook|pager|oncall|playbook)/i,
    patch: /(incident|runbook|pager|oncall|playbook)/i
  },
  {
    category: 'rollback',
    path: /(rollback|revert|down\.sql|migration)/i,
    patch: /(rollback|revert|down migration|reversible)/i
  },
  {
    category: 'data_migration',
    path: /(migration|migrations|schema|prisma|liquibase|flyway|\.sql$)/i,
    patch: /(alter table|create table|drop table|migration|schema|index)/i
  }
];

const SEVERITY_WEIGHT = {
  low: 3,
  medium: 6,
  high: 12,
  critical: 24
};

export function analyzePullRequest({ files = [], policy = DEFAULT_POLICY, pullRequest = {}, repository = {} }) {
  const normalisedPolicy = normalisePolicy(policy);
  const serviceMatches = matchServices(files, normalisedPolicy);
  const controlMatches = matchControls(files, normalisedPolicy);
  const categories = detectCategories(files);
  const findings = detectFindings(files, categories, controlMatches);
  const requiredReviewerEvidence = buildRequiredEvidence({
    serviceMatches,
    controlMatches,
    categories,
    findings
  });
  const suggestedTests = buildSuggestedTests({ controlMatches, categories, findings });
  const score = calculateRiskScore({
    files,
    serviceMatches,
    controlMatches,
    categories,
    findings
  });
  const risk = scoreToRisk(score, findings);
  const touchedDomains = buildTouchedDomains({ serviceMatches, categories });
  const auditSummary = buildAuditSummary({
    risk,
    categories,
    findings,
    requiredReviewerEvidence,
    pullRequest
  });

  return {
    risk,
    score,
    touchedDomains,
    findings,
    detectedRisks: findings.map((finding) => finding.title),
    requiredReviewerEvidence,
    suggestedTests,
    auditSummary,
    serviceMatches,
    controlMatches,
    categories: Array.from(categories),
    changedFiles: files.map((file) => ({
      filename: file.filename,
      status: file.status || 'modified',
      additions: Number(file.additions || 0),
      deletions: Number(file.deletions || 0)
    })),
    pullRequest: {
      number: pullRequest.number,
      title: pullRequest.title,
      url: pullRequest.html_url,
      headSha: pullRequest.head?.sha
    },
    repository: {
      fullName: repository.full_name,
      owner: repository.owner?.login,
      name: repository.name
    }
  };
}

function matchServices(files, policy) {
  const matches = [];

  for (const [name, service] of Object.entries(policy.services || {})) {
    const matchedFiles = files
      .filter((file) => matchesAny(file.filename, service.paths))
      .map((file) => file.filename);

    if (matchedFiles.length) {
      matches.push({
        name,
        riskLevel: service.risk_level || 'medium',
        requiredReviewers: service.required_reviewers || [],
        files: matchedFiles
      });
    }
  }

  return matches;
}

function matchControls(files, policy) {
  const matches = [];

  for (const [name, control] of Object.entries(policy.controls || {})) {
    const matchedFiles = files
      .filter((file) => matchesAny(file.filename, control.paths))
      .map((file) => file.filename);

    if (matchedFiles.length) {
      matches.push({
        name,
        requiredReviewers: control.required_reviewers || [],
        requiredTests: control.required_tests || [],
        files: matchedFiles
      });
    }
  }

  return matches;
}

function detectCategories(files) {
  const categories = new Set();

  for (const file of files) {
    const haystack = `${file.filename}\n${file.patch || ''}`;
    for (const rule of CATEGORY_RULES) {
      if (rule.path.test(file.filename) || rule.patch.test(haystack)) {
        categories.add(rule.category);
      }
    }
  }

  return categories;
}

function detectFindings(files, categories, controlMatches) {
  const findings = [];
  const text = files.map((file) => `${file.filename}\n${file.patch || ''}`).join('\n').toLowerCase();
  const filenames = files.map((file) => file.filename.toLowerCase());
  const hasControl = (name) => controlMatches.some((control) => control.name === name);

  if (
    categories.has('payments') &&
    /\b(retry|backoff|attempts?|timeout|timeoutms|dead[-_ ]?letter)\b/.test(text)
  ) {
    addFinding(findings, {
      title: 'Changes retry behaviour for payment capture',
      category: 'payments',
      severity: 'high',
      evidence: 'Payment flow changes mention retry, timeout, attempts, or backoff behaviour.'
    });
  }

  if (
    (categories.has('payments') || hasControl('idempotency')) &&
    /idempotenc/.test(text) &&
    /(key|hash|concat|date\.now|random|uuid|customer\.id|order\.id|payment\.id)/.test(text)
  ) {
    addFinding(findings, {
      title: 'Modifies idempotency key construction',
      category: 'payments',
      severity: 'high',
      evidence: 'The diff changes idempotency-related code and key material.'
    });
  }

  if (
    (categories.has('PII') || hasControl('pii_logging')) &&
    /(logger|log\.|console\.|audit)/.test(text) &&
    /(customer|email|phone|address|passport|ssn|dob|kyc|personal data)/.test(text)
  ) {
    addFinding(findings, {
      title: 'Alters customer data logging path',
      category: 'PII',
      severity: 'high',
      evidence: 'Logging or audit code references customer identifiers or personal data fields.'
    });
  }

  if (categories.has('data_migration') && !hasRollbackEvidence(files)) {
    addFinding(findings, {
      title: 'No migration rollback detected',
      category: 'data_migration',
      severity: 'medium',
      evidence: 'Migration/schema changes were detected without rollback, down migration, or revert evidence.'
    });
  }

  if (categories.has('third_party_dependency')) {
    addFinding(findings, {
      title: 'Changes third-party dependency surface',
      category: 'third_party_dependency',
      severity: text.includes('payment-gateway') || text.includes('stripe') || text.includes('adyen') ? 'high' : 'medium',
      evidence: 'Dependency or API client files changed in a way that may affect external integrations.'
    });
  }

  if (categories.has('ledger')) {
    addFinding(findings, {
      title: 'Modifies ledger posting path',
      category: 'ledger',
      severity: 'high',
      evidence: 'Ledger, journal, posting, or balance code is touched.'
    });
  }

  if (categories.has('customer_funds')) {
    addFinding(findings, {
      title: 'Touches customer funds movement path',
      category: 'customer_funds',
      severity: 'high',
      evidence: 'Customer funds, wallet, deposit, withdrawal, custody, or payout logic is touched.'
    });
  }

  if (categories.has('authentication')) {
    addFinding(findings, {
      title: 'Changes authentication or session boundary',
      category: 'authentication',
      severity: 'high',
      evidence: 'Authentication, token, password, MFA, or session handling code is touched.'
    });
  }

  if (categories.has('authorisation')) {
    addFinding(findings, {
      title: 'Changes authorisation boundary',
      category: 'authorisation',
      severity: 'high',
      evidence: 'Permissions, roles, scopes, ACL, or policy logic is touched.'
    });
  }

  if (categories.has('AML_sanctions')) {
    addFinding(findings, {
      title: 'Touches AML or sanctions screening path',
      category: 'AML_sanctions',
      severity: 'high',
      evidence: 'AML, sanctions, PEP, watchlist, or screening logic is touched.'
    });
  }

  if (categories.has('credit_decisioning')) {
    addFinding(findings, {
      title: 'Touches credit decisioning logic',
      category: 'credit_decisioning',
      severity: 'high',
      evidence: 'Credit, affordability, underwriting, score, or eligibility logic is touched.'
    });
  }

  if (categories.has('observability') && removedObservabilitySignal(files)) {
    addFinding(findings, {
      title: 'Reduces observability signal',
      category: 'observability',
      severity: 'medium',
      evidence: 'The diff removes logging, metrics, tracing, alerting, or audit statements.'
    });
  }

  if (hasHighRiskDomain(categories) && !filenames.some((filename) => /(^|\/)(test|tests|spec|__tests__)\//.test(filename) || /\.(test|spec)\./.test(filename))) {
    addFinding(findings, {
      title: 'No matching test changes detected for high-risk domain',
      category: 'observability',
      severity: 'medium',
      evidence: 'High-risk product domains changed without an accompanying test file in the PR.'
    });
  }

  return findings;
}

function buildRequiredEvidence({ serviceMatches, controlMatches, categories }) {
  const evidence = [];

  for (const service of serviceMatches) {
    for (const reviewer of service.requiredReviewers) {
      evidence.push(reviewRequirement(reviewer));
    }
  }

  for (const control of controlMatches) {
    for (const reviewer of control.requiredReviewers) {
      evidence.push(reviewRequirement(reviewer));
    }
  }

  if (categories.has('payments')) {
    evidence.push('Payments domain owner approval');
    evidence.push('Test evidence for duplicate-payment scenario');
  }
  if (categories.has('PII')) evidence.push('Data protection review');
  if (categories.has('ledger') || categories.has('reconciliation') || categories.has('customer_funds')) {
    evidence.push('Finance control owner approval');
  }
  if (categories.has('authentication') || categories.has('authorisation') || categories.has('third_party_dependency')) {
    evidence.push('Security review');
  }
  if (categories.has('AML_sanctions')) evidence.push('Compliance owner approval');
  if (categories.has('credit_decisioning')) evidence.push('Credit policy owner approval');
  if (categories.has('trading') || categories.has('settlement')) evidence.push('Trading operations approval');
  if (categories.has('data_migration') || categories.has('rollback')) evidence.push('Rollback plan');

  return uniqueHumanList(evidence);
}

function buildSuggestedTests({ controlMatches, categories }) {
  const tests = [];

  for (const control of controlMatches) {
    tests.push(...control.requiredTests.map(humaniseSlug));
  }

  if (categories.has('payments')) {
    tests.push('Duplicate webhook delivery');
    tests.push('Partial payment failure');
    tests.push('Retry idempotency');
  }
  if (categories.has('reconciliation')) tests.push('Reconciliation mismatch');
  if (categories.has('ledger')) tests.push('Ledger balance invariants');
  if (categories.has('PII')) tests.push('PII redaction in logs');
  if (categories.has('authentication')) tests.push('Session and token regression');
  if (categories.has('authorisation')) tests.push('Privilege boundary regression');
  if (categories.has('AML_sanctions')) tests.push('Sanctions screening false positive and false negative cases');
  if (categories.has('credit_decisioning')) tests.push('Credit policy decision fixtures');
  if (categories.has('third_party_dependency')) tests.push('Third-party API compatibility smoke test');
  if (categories.has('data_migration')) tests.push('Migration rollback');

  return uniqueHumanList(tests);
}

function calculateRiskScore({ files, serviceMatches, controlMatches, categories, findings }) {
  let score = 0;

  for (const service of serviceMatches) {
    score += RISK_VALUE[service.riskLevel] ?? RISK_VALUE.medium;
  }

  score += controlMatches.length * 8;

  for (const category of categories) {
    score += CATEGORY_WEIGHTS[category] || 5;
  }

  for (const finding of findings) {
    score += SEVERITY_WEIGHT[finding.severity] || SEVERITY_WEIGHT.medium;
  }

  const churn = files.reduce((total, file) => total + Number(file.additions || 0) + Number(file.deletions || 0), 0);
  if (churn > 800) score += 12;
  else if (churn > 200) score += 6;

  return score;
}

function scoreToRisk(score, findings) {
  if (findings.some((finding) => finding.severity === 'critical') || score >= 180) return 'CRITICAL';
  if (score >= 70) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

function buildTouchedDomains({ serviceMatches, categories }) {
  const domains = [];

  for (const service of serviceMatches) {
    domains.push(service.name);
  }

  for (const category of RISK_CATEGORIES) {
    if (categories.has(category)) {
      domains.push(CATEGORY_LABELS[category] || humaniseSlug(category));
    }
  }

  return uniqueHumanList(domains);
}

function buildAuditSummary({ risk, categories, findings, requiredReviewerEvidence, pullRequest }) {
  const title = pullRequest.title ? ` "${pullRequest.title}"` : '';
  let subject = `This PR${title} changes code with ${risk.toLowerCase()} operational risk.`;

  if (categories.has('payments')) {
    subject = `This PR${title} modifies the payment capture flow and may affect the firm's ability to process customer payments reliably.`;
  } else if (categories.has('ledger')) {
    subject = `This PR${title} modifies ledger posting logic and may affect financial record integrity.`;
  } else if (categories.has('PII')) {
    subject = `This PR${title} touches customer data handling and may affect privacy or data protection controls.`;
  } else if (categories.has('authentication') || categories.has('authorisation')) {
    subject = `This PR${title} changes access-control paths and may affect account security.`;
  }

  const findingSummary = findings.length
    ? ` Detected risks: ${findings.slice(0, 3).map((finding) => finding.title.toLowerCase()).join(', ')}.`
    : '';
  const evidenceSummary = requiredReviewerEvidence.length
    ? ` Evidence required before merge: ${requiredReviewerEvidence.slice(0, 4).map(lowerFirst).join(', ')}.`
    : ' Evidence required before merge: standard reviewer approval.';

  return `${subject}${findingSummary}${evidenceSummary}`;
}

function hasRollbackEvidence(files) {
  return files.some((file) => {
    const text = `${file.filename}\n${file.patch || ''}`.toLowerCase();
    return /(rollback|revert|down migration|down\.sql|drop column|drop table|reversible)/.test(text);
  });
}

function removedObservabilitySignal(files) {
  return files.some((file) => {
    const patch = file.patch || '';
    return patch
      .split(/\r?\n/)
      .some((line) => line.startsWith('-') && !line.startsWith('---') && /(logger|log\.|metric|trace|alert|audit)/i.test(line));
  });
}

function hasHighRiskDomain(categories) {
  return [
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
    'settlement'
  ].some((category) => categories.has(category));
}

function addFinding(findings, finding) {
  if (!findings.some((existing) => existing.title === finding.title)) {
    findings.push(finding);
  }
}

function reviewRequirement(reviewer) {
  const value = String(reviewer).toLowerCase();
  if (value === 'security') return 'Security review';
  if (value === 'data-protection' || value === 'data_protection' || value === 'dpo') return 'Data protection review';
  if (value === 'payments-owner') return 'Payments domain owner approval';
  if (value === 'finance-control') return 'Finance control owner approval';
  return `${humaniseSlug(reviewer)} approval`;
}

function humaniseSlug(value) {
  const words = String(value)
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .split(' ')
    .filter(Boolean);

  return words
    .map((word, index) => {
      if (['pii', 'aml', 'api', 'mfa'].includes(word.toLowerCase())) return word.toUpperCase();
      const lower = word.toLowerCase();
      return index === 0 ? lower[0].toUpperCase() + lower.slice(1) : lower;
    })
    .join(' ');
}

function lowerFirst(value) {
  return value ? value[0].toLowerCase() + value.slice(1) : value;
}

function uniqueHumanList(values) {
  const seen = new Set();
  const output = [];

  for (const value of values.filter(Boolean)) {
    const key = String(value).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    output.push(value);
  }

  return output;
}
