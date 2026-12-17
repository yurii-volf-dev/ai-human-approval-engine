export const ACTION_CATEGORIES = [
  "read_analytics",
  "draft_content",
  "external_send",
  "spending",
  "access_change",
  "prod_deploy",
] as const;

export type ActionCategory = (typeof ACTION_CATEGORIES)[number];
export type RiskLevel = "low" | "medium" | "high" | "critical";

export interface RiskPolicyConfig {
  spendingThresholdUsd: number;
  autoApproveLowRisk: boolean;
}

export interface RiskAssessment {
  riskLevel: RiskLevel;
  requiresApproval: boolean;
  reasons: string[];
}

export function isActionCategory(value: unknown): value is ActionCategory {
  return typeof value === "string" && (ACTION_CATEGORIES as readonly string[]).includes(value);
}

/**
 * Classifies an AI-proposed action into a deterministic risk tier and approval policy.
 */
export function classifyAction(
  input: { category: ActionCategory; amountUsd?: number | undefined },
  policy: RiskPolicyConfig,
): RiskAssessment {
  switch (input.category) {
    case "read_analytics":
    case "draft_content":
      return {
        riskLevel: "low",
        requiresApproval: !policy.autoApproveLowRisk,
        reasons: [
          policy.autoApproveLowRisk
            ? `Low-risk category "${input.category}" is eligible for auto-approval under active policy`
            : `Low-risk category "${input.category}" requires human review because AUTO_APPROVE_LOW_RISK=false`,
        ],
      };

    case "spending": {
      const amount = input.amountUsd ?? 0;
      if (amount > policy.spendingThresholdUsd) {
        return {
          riskLevel: "high",
          requiresApproval: true,
          reasons: [
            `Spending amount $${amount} exceeds policy threshold of $${policy.spendingThresholdUsd}`,
          ],
        };
      }
      return {
        riskLevel: "medium",
        requiresApproval: true,
        reasons: [
          `Financial spend ($${amount} <= $${policy.spendingThresholdUsd} threshold) still requires explicit operator sign-off`,
        ],
      };
    }

    case "external_send":
      return {
        riskLevel: "high",
        requiresApproval: true,
        reasons: [
          "External communications cannot be unsent and require explicit operator approval",
        ],
      };

    case "access_change":
    case "prod_deploy":
      return {
        riskLevel: "critical",
        requiresApproval: true,
        reasons: [
          `Critical action category "${input.category}" mandates challenge-code approval and payload hash lock`,
        ],
      };
  }
}
