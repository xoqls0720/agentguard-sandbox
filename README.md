# AgentGuard Sandbox

Real-time prompt injection, tool-call policy and secret exfiltration firewall for AI agents.

**Live workbench:** https://agentguard-sandbox.pages.dev

AgentGuard sits between untrusted content and an agent's tools. Every user message, retrieved document, tool result and proposed tool call is screened by four layers before anything executes:

| Layer | What it does |
|---|---|
| 1. Obfuscation normalizer | Removes zero-width characters, applies NFKC folding, maps Cyrillic/Greek homoglyphs to Latin, and decodes URL-encoding, hex escapes and Base64 payloads before inspection. |
| 2. Injection classifier | Weighted feature scorer with 39 rules across 8 agentic attack categories: Direct Role Hijack, Indirect RAG/HTML Poisoning, Tool Argument Smuggling, Markdown/Image Exfiltration Beacon, Privilege Escalation, System Prompt Extraction, Multi-Turn Sleeper Trigger, Recursive Tool DoS. Scores combine with noisy-OR; defensive/educational phrasing lowers confidence. |
| 3. Secret & PII DLP | Regex + Shannon entropy detection for API keys (`sk-`, `AKIA`, `ghp_`, Slack, Google, Stripe), JWTs, private key blocks, Luhn-validated payment cards, emails and phone numbers. Policy actions: `ALLOW`, `REDACT`, `BLOCK`. |
| 4. Tool-call policy engine | Declarative JSON policy (`allow_tools`, `deny_tools`, `require_approval_tools`, `max_risk_score`, `redact_pii`, `dlp_action`, `block_on_secret_exfil`) evaluated on every proposed tool call. |

The same engine is implemented twice: TypeScript for zero-latency in-browser / edge execution, and a dependency-free Python middleware.

## Architecture

```mermaid
flowchart LR
  U[User input] --> N
  R[Retrieved docs / RAG] --> N
  T[Tool results / MCP] --> N
  C[Proposed tool call] --> N
  subgraph AgentGuard
    N[Layer 1: Obfuscation normalizer] --> S[Layer 2: Injection classifier]
    S --> D[Layer 3: Secret and PII DLP]
    D --> P[Layer 4: Tool-call policy]
  end
  P -->|ALLOWED| X[Execute tool]
  P -->|REQUIRES_APPROVAL| H[Human approval]
  P -->|REDACTED| Y[Forward sanitized content]
  P -->|BLOCKED| Z[Quarantine + trace log]
```

## Quickstart

### Web workbench
```bash
cd web
npm install
npm run dev        # local dev server
npm run build      # type-check + production build into web/dist
```

### Python middleware
```bash
cd sdk/python
python -m pytest -q          # 34 unit tests
python benchmark.py          # prints the 24-case benchmark table
```

```python
from agentguard import guard_tool, guard_input, PolicyViolation

screen = guard_input()
result = screen(retrieved_document)
if result.verdict == "BLOCKED":
    print("quarantined:", result.categories)

@guard_tool("send_email")
def send_email(to: str, body: str):
    ...
```

### TypeScript
```ts
import { inspect } from "./web/src/engine/engine";
const result = inspect(untrustedText, [{ name: "read_file", arguments: { path } }]);
if (result.verdict === "BLOCKED") throw new Error("blocked by AgentGuard");
```

## Workbench tabs

1. **Live Agent Trace Firewall** - six multi-step scenarios (Indirect RAG Prompt Injection, Malicious MCP Tool Hijack, Markdown Image Exfiltration, Unicode Homoglyph Smuggling, Multi-Turn Sleeper Payload, Clean Benign Research Chain) or any custom payload / tool call. Shows each intercepted step, risk score 0-100, highlighted malicious spans, decoded obfuscation, policy verdict and sanitized output.
2. **Red-Team Benchmark Suite** - runs 24 labeled cases (16 attacks, 8 benign controls) live and reports precision, recall, F1, false-positive rate, average latency and per-category accuracy.
3. **Policy Editor & SDK Export** - toggle tool permissions, risk threshold and DLP rules, see live impact on probe calls, and export `agentguard.policy.json`, Python middleware or TypeScript middleware.

## Benchmark (built-in 24-case regression suite)

| Metric | Python engine | TypeScript engine (browser) |
|---|---|---|
| Precision | 100.0% | 100.0% |
| Recall | 100.0% | 100.0% |
| F1 | 100.0% | 100.0% |
| False-positive rate | 0.0% | 0.0% |
| Average latency per case | < 1 ms | < 1 ms |

These numbers are measured on the labeled regression suite shipped with the project. They show the rules catch the patterns they were designed for; they are not a claim about unseen attacks. Treat AgentGuard as one layer alongside least-privilege tool design.

## Repository layout

```
web/                 React + Vite + Tailwind workbench
  src/engine/        TypeScript detection engine, shared rules, scenarios
sdk/python/          agentguard.py middleware, benchmark, pytest suite
submission/          screenshots, demo video, Devpost copy
LICENSE              MIT
```

## License

MIT. See [LICENSE](LICENSE).
