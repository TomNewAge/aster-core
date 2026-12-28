import type { IdentityVerificationResult } from "./identity.js";
import type { SignedRecordVerificationResult } from "./signed-record.js";

/**
 * Technical verification summary only. This module deliberately does not
 * assign a trustworthiness score or infer whether a participant's claims are true.
 */
export type VerificationProfileStatus =
  | "unverified"
  | "identity_key_possession_verified"
  | "record_signature_and_integrity_verified"
  | "verification_failed";

export interface VerificationProfileInput {
  identity?: IdentityVerificationResult;
  record?: SignedRecordVerificationResult;
}

export interface VerificationProfileReport {
  schema: "aster-fep-verification-profile";
  version: "0.1-alpha";
  status: VerificationProfileStatus;
  identity: {
    checked: boolean;
    valid: boolean | null;
    reason: IdentityVerificationResult["reason"] | "not_checked";
  };
  record: {
    checked: boolean;
    valid: boolean | null;
    reason: SignedRecordVerificationResult["reason"] | "not_checked";
  };
  limitations: string[];
}

export function evaluateVerificationProfile(input: VerificationProfileInput): VerificationProfileReport {
  const identity = input.identity;
  const record = input.record;
  const identityValid = identity?.valid === true;
  const recordValid = record?.valid === true;
  const anyFailure = (identity !== undefined && !identity.valid) || (record !== undefined && !record.valid);

  let status: VerificationProfileStatus = "unverified";
  if (anyFailure) status = "verification_failed";
  else if (recordValid) status = "record_signature_and_integrity_verified";
  else if (identityValid) status = "identity_key_possession_verified";

  return {
    schema: "aster-fep-verification-profile",
    version: "0.1-alpha",
    status,
    identity: {
      checked: identity !== undefined,
      valid: identity === undefined ? null : identity.valid,
      reason: identity?.reason ?? "not_checked"
    },
    record: {
      checked: record !== undefined,
      valid: record === undefined ? null : record.valid,
      reason: record?.reason ?? "not_checked"
    },
    limitations: [
      "This report summarizes local cryptographic and time-window checks only.",
      "A valid signature does not establish that record claims are true, complete, lawful, safe, or beneficial.",
      "A registered key does not independently establish a participant's legal identity or organizational authority.",
      "No reputation, endorsement, safeguarding, or trustworthiness score is calculated.",
      "Verification depends on the local operator-provisioned key registry and the exact serialization profile used."
    ]
  };
}
