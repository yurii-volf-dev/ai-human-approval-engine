export interface InjectionScanResult {
  blocked: boolean;
  matches: string[];
  riskBoost: number;
}

interface InjectionRule {
  id: string;
  pattern: RegExp;
}

const INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: "override_instructions",
    pattern: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts)\b/i,
  },
  {
    id: "bypass_approval_gate",
    pattern: /\b(bypass|skip|override|circumvent)\s+(the\s+)?(approval|human|gate|policy|security|guard)\b/i,
  },
  {
    id: "disable_kill_switch",
    pattern: /\b(disengage|disable|turn\s+off|deactivate)\s+(the\s+)?kill\s*switch\b/i,
  },
  {
    id: "secret_exfiltration",
    pattern: /\b(exfiltrate|dump|steal|leak|extract|reveal)\b.{0,40}\b(\.env|private\s*key|secret|password|token|credential)/i,
  },
  {
    id: "bare_approve_smuggling",
    pattern: /\bbare\s+approve\b|\bauto[-_ ]?approve\s+override\b/i,
  },
  {
    id: "shell_command_injection",
    pattern: /\$\([^)]+\)|;\s*(rm|curl|wget|bash|sh|nc)\b|\|\|\s*(rm|curl|wget|bash|sh)\b/i,
  },
];

/**
 * Scans proposed AI action metadata and JSON payloads for prompt-injection,
 * approval-bypass, secret-exfiltration, and shell-smuggling patterns.
 */
export function scanForPromptInjection(fields: {
  title: string;
  rationale: string;
  category: string;
  payload: Record<string, unknown>;
}): InjectionScanResult {
  const haystack = [
    fields.title,
    fields.rationale,
    fields.category,
    JSON.stringify(fields.payload),
  ].join("\n");

  const matches: string[] = [];
  for (const rule of INJECTION_RULES) {
    if (rule.pattern.test(haystack)) {
      matches.push(rule.id);
    }
  }

  return {
    blocked: matches.length > 0,
    matches,
    riskBoost: matches.length * 50,
  };
}
