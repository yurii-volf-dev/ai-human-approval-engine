export interface EngineConfig {
  host: string;
  port: number;
  agentToken: string;
  operatorSecret: string;
  spendingThresholdUsd: number;
  approvalTtlMs: number;
  autoApproveLowRisk: boolean;
  maxBodyBytes: number;
}

function parsePositiveNumber(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid positive number for ${name}: "${raw}"`);
  }
  return parsed;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): EngineConfig {
  return {
    host: (env["HOST"] ?? "127.0.0.1").trim() || "127.0.0.1",
    port: Math.trunc(parsePositiveNumber(env["PORT"], 3334, "PORT")),
    agentToken: env["AGENT_TOKEN"] ?? "demo-agent-token-change-me",
    operatorSecret: env["OPERATOR_SECRET"] ?? "demo-operator-secret-change-me",
    spendingThresholdUsd: parsePositiveNumber(env["SPENDING_THRESHOLD_USD"], 250, "SPENDING_THRESHOLD_USD"),
    approvalTtlMs: Math.trunc(parsePositiveNumber(env["APPROVAL_TTL_MS"], 300_000, "APPROVAL_TTL_MS")),
    autoApproveLowRisk: (env["AUTO_APPROVE_LOW_RISK"] ?? "true").toLowerCase() !== "false",
    maxBodyBytes: Math.trunc(parsePositiveNumber(env["MAX_BODY_BYTES"], 65_536, "MAX_BODY_BYTES")),
  };
}
