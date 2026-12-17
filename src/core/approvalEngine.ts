import crypto from "node:crypto";
import { AuditChain, sortJsonValue, type AuditVerificationResult } from "./auditChain.js";
import { classifyAction, type ActionCategory, type RiskLevel, type RiskPolicyConfig } from "./policy.js";
import { scanForPromptInjection } from "../security/injectionGuard.js";

export type ActionStatus = "pending" | "approved" | "rejected" | "executed" | "blocked" | "expired";

export interface SubmitActionInput {
  agentId: string;
  category: ActionCategory;
  title: string;
  rationale: string;
  payload: Record<string, unknown>;
  amountUsd?: number | undefined;
}

export interface ActionRecord {
  id: string;
  agentId: string;
  category: ActionCategory;
  title: string;
  rationale: string;
  payload: Record<string, unknown>;
  amountUsd?: number | undefined;
  payloadHash: string;
  riskLevel: RiskLevel;
  reasons: string[];
  status: ActionStatus;
  challengeCode?: string | undefined;
  createdAt: number;
  expiresAt: number;
  decidedBy?: string | undefined;
  decidedAt?: number | undefined;
  rejectReason?: string | undefined;
  executedAt?: number | undefined;
  executionReceipt?: Record<string, unknown> | undefined;
}

export interface KillSwitchState {
  engaged: boolean;
  reason?: string | undefined;
  actor?: string | undefined;
  updatedAt?: string | undefined;
}

export type EngineErrorCode =
  | "KILL_SWITCH_ENGAGED"
  | "INJECTION_BLOCKED"
  | "INVALID_SECRET"
  | "INVALID_CHALLENGE"
  | "NOT_FOUND"
  | "EXPIRED"
  | "INVALID_STATE"
  | "ALREADY_EXECUTED"
  | "PAYLOAD_HASH_MISMATCH";

export type EngineResult<T> =
  | { ok: true; data: T }
  | { ok: false; code: EngineErrorCode; message: string; details?: Record<string, unknown> | undefined };

export function constantTimeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a, "utf8").digest();
  const hb = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

function generateChallengeCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(6);
  let out = "";
  for (let i = 0; i < 6; i++) {
    out += alphabet[(bytes[i] ?? 0) % alphabet.length];
  }
  return out;
}

export interface ApprovalEngineOptions extends RiskPolicyConfig {
  operatorSecret: string;
  approvalTtlMs: number;
}

/**
 * Stateful human-in-the-loop approval engine enforcing risk policy, prompt-injection
 * firewalling, SHA-256 payload locks, single-use execution, kill switch, and chained audit log.
 */
export class ApprovalEngine {
  private readonly policy: RiskPolicyConfig;
  private readonly operatorSecret: string;
  private readonly approvalTtlMs: number;
  private readonly actions = new Map<string, ActionRecord>();
  private readonly auditChain = new AuditChain();
  private killSwitch: KillSwitchState = { engaged: false };

  constructor(options: ApprovalEngineOptions) {
    this.policy = {
      spendingThresholdUsd: options.spendingThresholdUsd,
      autoApproveLowRisk: options.autoApproveLowRisk,
    };
    this.operatorSecret = options.operatorSecret;
    this.approvalTtlMs = options.approvalTtlMs;
  }

  canonicalPayloadHash(
    category: ActionCategory,
    title: string,
    payload: Record<string, unknown>,
    amountUsd?: number,
  ): string {
    const canonical = JSON.stringify(
      sortJsonValue({
        category,
        title,
        payload,
        ...(amountUsd !== undefined ? { amountUsd } : {}),
      }),
    );
    return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
  }

  engageKillSwitch(operatorSecret: string, reason: string, actor: string, now: number = Date.now()): EngineResult<KillSwitchState> {
    if (!constantTimeEqual(operatorSecret, this.operatorSecret)) {
      this.auditChain.append("kill_switch.engage_denied", actor, { reason: "INVALID_SECRET" }, undefined, new Date(now));
      return { ok: false, code: "INVALID_SECRET", message: "Operator secret is invalid" };
    }
    this.killSwitch = {
      engaged: true,
      reason: reason.trim() || "Emergency operator halt",
      actor,
      updatedAt: new Date(now).toISOString(),
    };
    this.auditChain.append("kill_switch.engaged", actor, { reason: this.killSwitch.reason }, undefined, new Date(now));
    return { ok: true, data: { ...this.killSwitch } };
  }

  disengageKillSwitch(operatorSecret: string, actor: string, now: number = Date.now()): EngineResult<KillSwitchState> {
    if (!constantTimeEqual(operatorSecret, this.operatorSecret)) {
      this.auditChain.append("kill_switch.disengage_denied", actor, { reason: "INVALID_SECRET" }, undefined, new Date(now));
      return { ok: false, code: "INVALID_SECRET", message: "Operator secret is invalid" };
    }
    this.killSwitch = {
      engaged: false,
      actor,
      updatedAt: new Date(now).toISOString(),
    };
    this.auditChain.append("kill_switch.disengaged", actor, {}, undefined, new Date(now));
    return { ok: true, data: { ...this.killSwitch } };
  }

  submitAction(input: SubmitActionInput, now: number = Date.now()): EngineResult<ActionRecord> {
    if (this.killSwitch.engaged) {
      this.auditChain.append(
        "action.submission_halted",
        input.agentId,
        { category: input.category, title: input.title, killSwitchReason: this.killSwitch.reason },
        undefined,
        new Date(now),
      );
      return {
        ok: false,
        code: "KILL_SWITCH_ENGAGED",
        message: `Global kill switch is engaged: ${this.killSwitch.reason ?? "halted"}`,
      };
    }

    const id = crypto.randomUUID();
    const payloadHash = this.canonicalPayloadHash(input.category, input.title, input.payload, input.amountUsd);
    const scan = scanForPromptInjection({
      title: input.title,
      rationale: input.rationale,
      category: input.category,
      payload: input.payload,
    });

    if (scan.blocked) {
      const blockedRecord: ActionRecord = {
        id,
        agentId: input.agentId,
        category: input.category,
        title: input.title,
        rationale: input.rationale,
        payload: structuredClone(input.payload),
        ...(input.amountUsd !== undefined ? { amountUsd: input.amountUsd } : {}),
        payloadHash,
        riskLevel: "critical",
        reasons: [`Blocked by prompt-injection firewall (${scan.matches.join(", ")})`],
        status: "blocked",
        createdAt: now,
        expiresAt: now,
      };
      this.actions.set(id, blockedRecord);
      this.auditChain.append(
        "action.blocked_injection",
        input.agentId,
        { matches: scan.matches, payloadHash },
        id,
        new Date(now),
      );
      return {
        ok: false,
        code: "INJECTION_BLOCKED",
        message: `Action blocked by prompt-injection guard: ${scan.matches.join(", ")}`,
        details: { actionId: id, matches: scan.matches },
      };
    }

    const assessment = classifyAction({ category: input.category, amountUsd: input.amountUsd }, this.policy);
    const autoApproved = !assessment.requiresApproval;
    const challengeCode = autoApproved ? undefined : generateChallengeCode();

    const record: ActionRecord = {
      id,
      agentId: input.agentId,
      category: input.category,
      title: input.title,
      rationale: input.rationale,
      payload: structuredClone(input.payload),
      ...(input.amountUsd !== undefined ? { amountUsd: input.amountUsd } : {}),
      payloadHash,
      riskLevel: assessment.riskLevel,
      reasons: assessment.reasons,
      status: autoApproved ? "approved" : "pending",
      ...(challengeCode !== undefined ? { challengeCode } : {}),
      createdAt: now,
      expiresAt: now + this.approvalTtlMs,
      ...(autoApproved ? { decidedBy: "policy-auto-approve", decidedAt: now } : {}),
    };

    this.actions.set(id, record);
    this.auditChain.append(
      autoApproved ? "action.auto_approved" : "action.submitted_pending",
      input.agentId,
      {
        category: input.category,
        riskLevel: assessment.riskLevel,
        payloadHash,
        ...(input.amountUsd !== undefined ? { amountUsd: input.amountUsd } : {}),
      },
      id,
      new Date(now),
    );

    return { ok: true, data: structuredClone(record) };
  }

  approveAction(
    actionId: string,
    operatorSecret: string,
    challengeCode: string,
    actor: string,
    now: number = Date.now(),
  ): EngineResult<ActionRecord> {
    if (!constantTimeEqual(operatorSecret, this.operatorSecret)) {
      this.auditChain.append("action.approve_denied", actor, { reason: "INVALID_SECRET" }, actionId, new Date(now));
      return { ok: false, code: "INVALID_SECRET", message: "Operator secret is invalid" };
    }
    if (this.killSwitch.engaged) {
      return {
        ok: false,
        code: "KILL_SWITCH_ENGAGED",
        message: "Cannot approve actions while global kill switch is engaged",
      };
    }

    const record = this.actions.get(actionId);
    if (record === undefined) {
      return { ok: false, code: "NOT_FOUND", message: `Action "${actionId}" not found` };
    }
    if (now > record.expiresAt) {
      record.status = "expired";
      return { ok: false, code: "EXPIRED", message: `Action "${actionId}" approval window has expired` };
    }
    if (record.status !== "pending") {
      return { ok: false, code: "INVALID_STATE", message: `Action "${actionId}" is in state "${record.status}"` };
    }
    if (record.challengeCode === undefined || !constantTimeEqual(challengeCode.trim().toUpperCase(), record.challengeCode)) {
      this.auditChain.append("action.approve_denied", actor, { reason: "INVALID_CHALLENGE" }, actionId, new Date(now));
      return { ok: false, code: "INVALID_CHALLENGE", message: "Challenge code mismatch" };
    }

    record.status = "approved";
    record.decidedBy = actor;
    record.decidedAt = now;
    this.auditChain.append(
      "action.approved",
      actor,
      { payloadHash: record.payloadHash, category: record.category },
      actionId,
      new Date(now),
    );
    return { ok: true, data: structuredClone(record) };
  }

  rejectAction(
    actionId: string,
    operatorSecret: string,
    reason: string,
    actor: string,
    now: number = Date.now(),
  ): EngineResult<ActionRecord> {
    if (!constantTimeEqual(operatorSecret, this.operatorSecret)) {
      return { ok: false, code: "INVALID_SECRET", message: "Operator secret is invalid" };
    }
    const record = this.actions.get(actionId);
    if (record === undefined) {
      return { ok: false, code: "NOT_FOUND", message: `Action "${actionId}" not found` };
    }
    if (record.status !== "pending" && record.status !== "approved") {
      return { ok: false, code: "INVALID_STATE", message: `Action "${actionId}" is in state "${record.status}"` };
    }
    record.status = "rejected";
    record.decidedBy = actor;
    record.decidedAt = now;
    record.rejectReason = reason.trim() || "Rejected by operator";
    this.auditChain.append(
      "action.rejected",
      actor,
      { reason: record.rejectReason },
      actionId,
      new Date(now),
    );
    return { ok: true, data: structuredClone(record) };
  }

  executeAction(
    actionId: string,
    expectedPayload?: Record<string, unknown>,
    now: number = Date.now(),
  ): EngineResult<ActionRecord> {
    if (this.killSwitch.engaged) {
      this.auditChain.append(
        "action.execution_halted",
        "system",
        { reason: this.killSwitch.reason },
        actionId,
        new Date(now),
      );
      return {
        ok: false,
        code: "KILL_SWITCH_ENGAGED",
        message: `Execution blocked: global kill switch engaged (${this.killSwitch.reason ?? "halted"})`,
      };
    }

    const record = this.actions.get(actionId);
    if (record === undefined) {
      return { ok: false, code: "NOT_FOUND", message: `Action "${actionId}" not found` };
    }
    if (record.status === "executed") {
      return { ok: false, code: "ALREADY_EXECUTED", message: `Action "${actionId}" has already been executed` };
    }
    if (record.status !== "approved") {
      return { ok: false, code: "INVALID_STATE", message: `Action "${actionId}" is in state "${record.status}" and not approved` };
    }
    if (now > record.expiresAt) {
      record.status = "expired";
      return { ok: false, code: "EXPIRED", message: `Action "${actionId}" approval has expired` };
    }

    const payloadToVerify = expectedPayload ?? record.payload;
    const actualHash = this.canonicalPayloadHash(record.category, record.title, payloadToVerify, record.amountUsd);
    if (!constantTimeEqual(actualHash, record.payloadHash)) {
      this.auditChain.append(
        "action.execution_tamper_rejected",
        record.agentId,
        { expectedHash: record.payloadHash, actualHash },
        actionId,
        new Date(now),
      );
      return {
        ok: false,
        code: "PAYLOAD_HASH_MISMATCH",
        message: "Execution payload does not match the approved SHA-256 payload digest",
      };
    }

    record.status = "executed";
    record.executedAt = now;
    record.executionReceipt = {
      receiptId: crypto.randomUUID(),
      category: record.category,
      payloadHash: record.payloadHash,
      approvedBy: record.decidedBy ?? "unknown",
      executedAt: new Date(now).toISOString(),
    };

    this.auditChain.append(
      "action.executed",
      record.agentId,
      { receiptId: record.executionReceipt["receiptId"], payloadHash: record.payloadHash },
      actionId,
      new Date(now),
    );

    return { ok: true, data: structuredClone(record) };
  }

  verifyAuditChain(): AuditVerificationResult {
    return this.auditChain.verifyChain();
  }

  getStateSnapshot(): {
    policy: RiskPolicyConfig & { approvalTtlMs: number };
    killSwitch: KillSwitchState;
    actions: ActionRecord[];
    audit: { summary: AuditVerificationResult; entries: ReturnType<AuditChain["getEntries"]> };
  } {
    const actions = Array.from(this.actions.values())
      .map((a) => structuredClone(a))
      .sort((a, b) => b.createdAt - a.createdAt);
    return {
      policy: {
        ...this.policy,
        approvalTtlMs: this.approvalTtlMs,
      },
      killSwitch: { ...this.killSwitch },
      actions,
      audit: {
        summary: this.auditChain.verifyChain(),
        entries: this.auditChain.getEntries(),
      },
    };
  }
}
