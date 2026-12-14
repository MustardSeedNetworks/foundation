// Password step-up for actions that change the host (foundation pkg/stepup).
// The product's adapter trades the password for a grant and sends the guarded
// request with the token in its own header. Neither request may be retried: a
// retried password check counts as another failure toward the account lock,
// and a retried action presents a token the first attempt already spent.
import type { ApiError } from './errors.js';

/** How long a grant stays redeemable; pkg/stepup.Lifetime. */
export const STEP_UP_LIFETIME_MS = 5 * 60 * 1000;

/** The server's answer to a step-up: one token for one guarded request. */
export interface StepUpGrant {
  token: string;
  /** RFC 3339. */
  expiresAt: string;
}

/** Validates a step-up response body before its token is used. */
export function isStepUpGrant(body: unknown): body is StepUpGrant {
  if (typeof body !== 'object' || body === null) return false;
  const { token, expiresAt } = body as Record<string, unknown>;
  return (
    typeof token === 'string' &&
    token !== '' &&
    typeof expiresAt === 'string' &&
    !Number.isNaN(Date.parse(expiresAt))
  );
}

/**
 * A guarded request refused for want of a fresh step-up: the refusal names
 * the product's step-up header. Ask for the password, never sign out.
 */
export function isStepUpRequired(error: ApiError, header: string): boolean {
  return error.code === 'permission_denied' && error.field === header;
}

/**
 * The password entered at the step-up prompt was wrong. It is a 403 on the
 * `password` field, not a 401, because the session is still valid: show it on
 * the field and keep the operator signed in.
 */
export function isStepUpPasswordWrong(error: ApiError): boolean {
  return error.code === 'permission_denied' && error.field === 'password';
}
