import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import type { EngineConfig } from "./config.js";
import { ApprovalEngine, constantTimeEqual, type EngineErrorCode } from "./core/approvalEngine.js";
import { isActionCategory } from "./core/policy.js";

export interface ApprovalServerOptions {
  engine: ApprovalEngine;
  config: EngineConfig;
  publicDir?: string | undefined;
}

export interface ApprovalServerHandle {
  httpServer: http.Server;
  start: () => Promise<{ host: string; port: number }>;
  stop: () => Promise<void>;
}

class BodyLimitError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeds ${maxBytes} bytes`);
  }
}

async function readJsonBody(req: http.IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new BodyLimitError(maxBytes);
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (raw === "") {
    return {};
  }
  const parsed = JSON.parse(raw) as unknown;
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new SyntaxError("Expected JSON object");
  }
  return parsed as Record<string, unknown>;
}

function headerFirst(val: string | string[] | undefined): string {
  if (Array.isArray(val)) {
    return val[0] ?? "";
  }
  return val ?? "";
}

function sendJson(res: http.ServerResponse, statusCode: number, body: unknown): void {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

function statusForEngineError(code: EngineErrorCode): number {
  const map: Record<EngineErrorCode, number> = {
    KILL_SWITCH_ENGAGED: 423,
    INJECTION_BLOCKED: 403,
    INVALID_SECRET: 403,
    INVALID_CHALLENGE: 403,
    PAYLOAD_HASH_MISMATCH: 403,
    NOT_FOUND: 404,
    INVALID_STATE: 409,
    ALREADY_EXECUTED: 409,
    EXPIRED: 410,
  };
  return map[code];
}

function isAuthorizedAgent(req: http.IncomingMessage, expectedToken: string): boolean {
  const auth = headerFirst(req.headers.authorization).trim();
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  if (match !== null && match[1] !== undefined) {
    return constantTimeEqual(match[1].trim(), expectedToken);
  }
  // Allow interactive local browser workbench submissions when explicitly marked.
  return headerFirst(req.headers["x-demo-workbench"]) === "1";
}

export function createApprovalServer(options: ApprovalServerOptions): ApprovalServerHandle {
  const { engine, config } = options;
  const publicDir = options.publicDir ?? path.resolve(import.meta.dirname, "../../public");

  const httpServer = http.createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const reqUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
    const pathname = reqUrl.pathname;

    if (method === "GET" && pathname === "/") {
      try {
        const html = await fs.readFile(path.join(publicDir, "index.html"), "utf8");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "SAMEORIGIN",
          "Referrer-Policy": "no-referrer",
          "Content-Security-Policy":
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';",
        });
        res.end(html);
      } catch {
        sendJson(res, 500, { error: "Failed to load workbench UI" });
      }
      return;
    }

    if (method === "GET" && pathname === "/health") {
      const snap = engine.getStateSnapshot();
      sendJson(res, 200, {
        status: "ok",
        service: "ai-human-approval-engine",
        killSwitchEngaged: snap.killSwitch.engaged,
        actionsCount: snap.actions.length,
        auditChainValid: snap.audit.summary.valid,
        uptimeSeconds: Math.round(process.uptime()),
      });
      return;
    }

    if (method === "GET" && pathname === "/api/state") {
      sendJson(res, 200, engine.getStateSnapshot());
      return;
    }

    if (method === "GET" && pathname === "/api/audit/verify") {
      sendJson(res, 200, engine.verifyAuditChain());
      return;
    }

    const readBodyOrRespondError = async (): Promise<Record<string, unknown> | null> => {
      try {
        return await readJsonBody(req, config.maxBodyBytes);
      } catch (err) {
        if (err instanceof BodyLimitError) {
          sendJson(res, 413, { error: err.message });
          return null;
        }
        sendJson(res, 400, { error: "Invalid JSON body" });
        return null;
      }
    };

    if (method === "POST" && pathname === "/api/actions") {
      if (!isAuthorizedAgent(req, config.agentToken)) {
        sendJson(res, 401, { error: "Unauthorized agent token" });
        return;
      }
      const body = await readBodyOrRespondError();
      if (body === null) return;

      const category = body["category"];
      const title = typeof body["title"] === "string" ? body["title"].trim() : "";
      const rationale = typeof body["rationale"] === "string" ? body["rationale"].trim() : "";
      const agentId = typeof body["agentId"] === "string" && body["agentId"].trim() !== ""
        ? body["agentId"].trim()
        : "agent-default";
      const payloadRaw = body["payload"];
      const amountRaw = body["amountUsd"];

      if (!isActionCategory(category)) {
        sendJson(res, 400, { error: "Invalid or missing action category" });
        return;
      }
      if (title.length === 0 || title.length > 200) {
        sendJson(res, 400, { error: "Field \"title\" must be 1..200 characters" });
        return;
      }
      if (typeof payloadRaw !== "object" || payloadRaw === null || Array.isArray(payloadRaw)) {
        sendJson(res, 400, { error: "Field \"payload\" must be a JSON object" });
        return;
      }
      let amountUsd: number | undefined;
      if (amountRaw !== undefined) {
        if (typeof amountRaw !== "number" || !Number.isFinite(amountRaw) || amountRaw < 0) {
          sendJson(res, 400, { error: "Field \"amountUsd\" must be a non-negative finite number" });
          return;
        }
        amountUsd = amountRaw;
      }

      const result = engine.submitAction({
        agentId,
        category,
        title,
        rationale,
        payload: payloadRaw as Record<string, unknown>,
        amountUsd,
      });

      if (!result.ok) {
        sendJson(res, statusForEngineError(result.code), {
          error: result.message,
          code: result.code,
          ...(result.details !== undefined ? { details: result.details } : {}),
        });
        return;
      }

      sendJson(res, 201, { action: result.data });
      return;
    }

    const approveMatch = /^\/api\/actions\/([^/]+)\/approve$/.exec(pathname);
    if (method === "POST" && approveMatch?.[1] !== undefined) {
      const actionId = decodeURIComponent(approveMatch[1]);
      const operatorSecret = headerFirst(req.headers["x-operator-secret"]);
      const body = await readBodyOrRespondError();
      if (body === null) return;

      const challengeCode = typeof body["challengeCode"] === "string" ? body["challengeCode"] : "";
      const actor = typeof body["actor"] === "string" && body["actor"].trim() !== ""
        ? body["actor"].trim()
        : "operator";

      const result = engine.approveAction(actionId, operatorSecret, challengeCode, actor);
      if (!result.ok) {
        sendJson(res, statusForEngineError(result.code), { error: result.message, code: result.code });
        return;
      }
      sendJson(res, 200, { action: result.data });
      return;
    }

    const rejectMatch = /^\/api\/actions\/([^/]+)\/reject$/.exec(pathname);
    if (method === "POST" && rejectMatch?.[1] !== undefined) {
      const actionId = decodeURIComponent(rejectMatch[1]);
      const operatorSecret = headerFirst(req.headers["x-operator-secret"]);
      const body = await readBodyOrRespondError();
      if (body === null) return;

      const reason = typeof body["reason"] === "string" ? body["reason"] : "Rejected by operator";
      const actor = typeof body["actor"] === "string" && body["actor"].trim() !== ""
        ? body["actor"].trim()
        : "operator";

      const result = engine.rejectAction(actionId, operatorSecret, reason, actor);
      if (!result.ok) {
        sendJson(res, statusForEngineError(result.code), { error: result.message, code: result.code });
        return;
      }
      sendJson(res, 200, { action: result.data });
      return;
    }

    const execMatch = /^\/api\/actions\/([^/]+)\/execute$/.exec(pathname);
    if (method === "POST" && execMatch?.[1] !== undefined) {
      if (!isAuthorizedAgent(req, config.agentToken)) {
        sendJson(res, 401, { error: "Unauthorized agent token" });
        return;
      }
      const actionId = decodeURIComponent(execMatch[1]);
      const body = await readBodyOrRespondError();
      if (body === null) return;

      const payloadRaw = body["payload"];
      let expectedPayload: Record<string, unknown> | undefined;
      if (payloadRaw !== undefined) {
        if (typeof payloadRaw !== "object" || payloadRaw === null || Array.isArray(payloadRaw)) {
          sendJson(res, 400, { error: "Optional \"payload\" must be a JSON object" });
          return;
        }
        expectedPayload = payloadRaw as Record<string, unknown>;
      }

      const result = engine.executeAction(actionId, expectedPayload);
      if (!result.ok) {
        sendJson(res, statusForEngineError(result.code), { error: result.message, code: result.code });
        return;
      }
      sendJson(res, 200, { action: result.data });
      return;
    }

    if (method === "POST" && pathname === "/api/kill-switch/engage") {
      const operatorSecret = headerFirst(req.headers["x-operator-secret"]);
      const body = await readBodyOrRespondError();
      if (body === null) return;
      const reason = typeof body["reason"] === "string" ? body["reason"] : "Manual operator halt";
      const actor = typeof body["actor"] === "string" && body["actor"].trim() !== ""
        ? body["actor"].trim()
        : "operator";

      const result = engine.engageKillSwitch(operatorSecret, reason, actor);
      if (!result.ok) {
        sendJson(res, statusForEngineError(result.code), { error: result.message, code: result.code });
        return;
      }
      sendJson(res, 200, { killSwitch: result.data });
      return;
    }

    if (method === "POST" && pathname === "/api/kill-switch/disengage") {
      const operatorSecret = headerFirst(req.headers["x-operator-secret"]);
      const body = await readBodyOrRespondError();
      if (body === null) return;
      const actor = typeof body["actor"] === "string" && body["actor"].trim() !== ""
        ? body["actor"].trim()
        : "operator";

      const result = engine.disengageKillSwitch(operatorSecret, actor);
      if (!result.ok) {
        sendJson(res, statusForEngineError(result.code), { error: result.message, code: result.code });
        return;
      }
      sendJson(res, 200, { killSwitch: result.data });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  });

  return {
    httpServer,
    start: () =>
      new Promise((resolve, reject) => {
        httpServer.once("error", reject);
        httpServer.listen(config.port, config.host, () => {
          httpServer.off("error", reject);
          const addr = httpServer.address();
          if (addr === null || typeof addr === "string") {
            resolve({ host: config.host, port: config.port });
          } else {
            resolve({ host: addr.address, port: addr.port });
          }
        });
      }),
    stop: () =>
      new Promise((resolve, reject) => {
        httpServer.close((err) => {
          if (err) {
            reject(err);
          } else {
            resolve();
          }
        });
      }),
  };
}
