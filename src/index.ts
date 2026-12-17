import { loadConfig } from "./config.js";
import { ApprovalEngine } from "./core/approvalEngine.js";
import { createApprovalServer } from "./server.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const engine = new ApprovalEngine({
    operatorSecret: config.operatorSecret,
    spendingThresholdUsd: config.spendingThresholdUsd,
    approvalTtlMs: config.approvalTtlMs,
    autoApproveLowRisk: config.autoApproveLowRisk,
  });

  const server = createApprovalServer({ engine, config });
  const bound = await server.start();
  process.stderr.write(
    `[ai-human-approval-engine] Listening on http://${bound.host}:${bound.port} (spending threshold=$${config.spendingThresholdUsd})\n`,
  );

  const shutdown = async (): Promise<void> => {
    await server.stop();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
}

void main().catch((err) => {
  process.stderr.write(
    `[ai-human-approval-engine] Fatal error: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exit(1);
});
