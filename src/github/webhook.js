import { createHmac, timingSafeEqual } from 'node:crypto';

export function verifyGitHubSignature({ secret, body, signature }) {
  if (!secret) return true;
  if (!signature || !signature.startsWith('sha256=')) return false;

  const expected = `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
  const expectedBuffer = Buffer.from(expected);
  const actualBuffer = Buffer.from(signature);

  if (expectedBuffer.length !== actualBuffer.length) return false;
  return timingSafeEqual(expectedBuffer, actualBuffer);
}

export function isPullRequestActionSupported(action) {
  return ['opened', 'reopened', 'synchronize', 'ready_for_review'].includes(action);
}
