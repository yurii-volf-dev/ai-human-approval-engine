# AI Human Approval Engine

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-24%20ESM-339933?logo=nodedotjs&logoColor=white)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%20Strict-3178C6?logo=typescript&logoColor=white)](tsconfig.json)
[![Runtime Deps](https://img.shields.io/badge/Runtime%20Dependencies-0-0F766E)](package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **zero-runtime-dependency Human-in-the-Loop (HITL) Approval Engine** for autonomous AI agents in strict TypeScript & Node.js v24. Enforces prompt-injection firewalling, deterministic risk classification, **SHA-256 payload-locked challenge approvals**, a **Global Kill Switch**, and a **tamper-evident SHA-256 hash-chained audit ledger** with an interactive Operator Workbench UI.

---

## Architecture

```mermaid
flowchart TD
    A["AI Agent Proposal<br/>(POST /api/actions)"] --> KS{"Global Kill Switch<br/>Engaged?"}
    KS -->|Yes| HALT["423 Blocked + Audit Chain"]
    KS -->|No| IG["Prompt-Injection Guard<br/>(override / bypass / exfil / shell)"]
    IG -->|Blocked| BLK["403 Rejected + Audit Chain"]
    IG -->|Clean| POL["Policy Risk Classifier<br/>(low / medium / high / critical)"]
    POL -->|Low Risk + Auto-Approve| APP["Approved State<br/>(SHA-256 payloadHash)"]
    POL -->|Medium / High / Critical| PND["Pending Human Review<br/>(6-char challengeCode + TTL)"]
    PND -->|Operator Secret + Challenge Code| APP
    APP -->|POST /execute + Payload Verify| CHK{"Hash Match &<br/>Single-Use?"}
    CHK -->|Mismatch / Replay| REJ["403 / 409 Rejected"]
    CHK -->|Exact Match| EXEC["Executed Receipt + Hash-Chained Audit Ledger"]
```

---

## Security Controls

| Control | Behavior | Source |
|---|---|---|
| **Prompt-Injection Firewall** | Scans titles, rationales, and JSON payloads for instruction overrides, gate-bypass attempts, kill-switch tampering, secret exfiltration, and shell command smuggling. | [`src/security/injectionGuard.ts`](src/security/injectionGuard.ts) |
| **Deterministic Risk Policy** | Classifies actions across 6 categories (`read_analytics`, `draft_content`, `spending`, `external_send`, `access_change`, `prod_deploy`) with configurable `$USD` spending thresholds. | [`src/core/policy.ts`](src/core/policy.ts) |
| **SHA-256 Payload Lock & Challenge** | Binds every operator approval to the canonical sorted-key SHA-256 digest (`category` + `title` + `payload` + `amountUsd`) and a 6-char challenge code verified with constant-time `crypto.timingSafeEqual`. | [`src/core/approvalEngine.ts`](src/core/approvalEngine.ts) |
| **Global Kill Switch** | Instant operator halt (`POST /api/kill-switch/engage`) blocking new proposals, approvals, and executions until explicitly disengaged. | [`src/core/approvalEngine.ts`](src/core/approvalEngine.ts) |
| **Hash-Chained Audit Ledger** | Every state transition appends an immutable entry linking `prevHash` + canonical JSON -> `entryHash` (`SHA-256`), verifiable on demand via `GET /api/audit/verify`. | [`src/core/auditChain.ts`](src/core/auditChain.ts) |

---

## Quickstart

```bash
npm install
npm run typecheck
npm test
```

### Start Server & Operator Workbench UI

```bash
cp .env.example .env
npm run build
npm start
# Open http://127.0.0.1:3334/
```

### Run Hardened Docker Container

```bash
docker compose up --build
```

---

## REST API Walkthrough (`curl`)

1. **Submit a high-risk spending proposal (`$480 > $250` threshold):**
   ```bash
   curl -s -X POST http://127.0.0.1:3334/api/actions \
     -H "Authorization: Bearer demo-agent-token-change-me" \
     -H "Content-Type: application/json" \
     -d '{"agentId":"billing-agent","category":"spending","title":"Provision EU GPU node","rationale":"Scale inference pool","amountUsd":480,"payload":{"region":"eu-central","nodes":1}}'
   ```

2. **Operator approves using `X-Operator-Secret` + `challengeCode`:**
   ```bash
   curl -s -X POST http://127.0.0.1:3334/api/actions/<ACTION_ID>/approve \
     -H "X-Operator-Secret: demo-operator-secret-change-me" \
     -H "Content-Type: application/json" \
     -d '{"challengeCode":"<CHALLENGE_CODE>","actor":"platform-lead"}'
   ```

3. **Execute with identical payload (mutated payloads return `403 PAYLOAD_HASH_MISMATCH`):**
   ```bash
   curl -s -X POST http://127.0.0.1:3334/api/actions/<ACTION_ID>/execute \
     -H "Authorization: Bearer demo-agent-token-change-me" \
     -H "Content-Type: application/json" \
     -d '{"payload":{"region":"eu-central","nodes":1}}'
   ```

4. **Verify cryptographic audit chain continuity:**
   ```bash
   curl -s http://127.0.0.1:3334/api/audit/verify
   ```

---

Built by **Yurii Volf** · [yuriivolf.dev](https://yuriivolf.dev) · [yurii.volf.dev@gmail.com](mailto:yurii.volf.dev@gmail.com)
