# Devpost Submission - AgentGuard Sandbox

**Track:** AI + Cybersecurity

**Project name:** AgentGuard Sandbox

**Live demo:** https://agentguard-sandbox.pages.dev

## Tagline
A real-time firewall for AI agents: decode hidden prompt injections, score tool calls, and stop secret exfiltration before a tool ever runs.

## Inspiration
AI agents now read web pages, emails, PDFs and MCP tool results, and then act on them with real tools: sending mail, reading files, calling APIs. The dangerous instructions are often not typed by the user at all. They arrive inside retrieved content, sometimes hidden in HTML comments, disguised with lookalike Unicode characters, or encoded in Base64. We wanted a guard that developers can actually watch working: one that shows which step of an agent trace was intercepted, why, and what sanitized content was allowed through.

## What it does
AgentGuard Sandbox inspects every step of an agent trace before execution and returns a verdict: ALLOWED, REDACTED, REQUIRES_APPROVAL or BLOCKED.

- **Live Agent Trace Firewall:** pick one of six realistic multi-step scenarios (Indirect RAG Prompt Injection, Malicious MCP Tool Hijack, Markdown Image Exfiltration, Unicode Homoglyph Smuggling, Multi-Turn Sleeper Payload, Clean Benign Research Chain) or paste your own prompt or tool call. Each step shows a risk score from 0 to 100, the exact malicious span highlighted, which obfuscation layers were decoded, the policy verdict, and the sanitized output passed downstream.
- **Red-Team Benchmark Suite:** one click runs 24 labeled adversarial and benign cases in the browser and reports precision, recall, F1, false-positive rate, average latency and per-category accuracy.
- **Policy Editor & SDK Export:** toggle tool permissions (allow / approval / deny), the risk threshold and DLP behavior, watch the impact on probe calls update live, and export `agentguard.policy.json`, a Python decorator middleware or TypeScript middleware.

## How we built it
The detection engine is implemented twice, with shared rule data so both ports agree:

1. **Obfuscation normalizer** removes zero-width characters, applies NFKC folding, maps Cyrillic and Greek homoglyphs to Latin, and decodes URL-encoding, hex and Base64 payloads before any matching happens.
2. **Structural and semantic injection classifier** uses 39 weighted rules across eight OWASP LLM / agentic attack categories: Direct Role Hijack, Indirect RAG/HTML Poisoning, Tool Argument Smuggling, Markdown/Image Exfiltration Beacon, Privilege Escalation, System Prompt Extraction, Multi-Turn Sleeper Trigger and Recursive Tool DoS. Category scores are combined with a noisy-OR, obfuscated attacks get an extra penalty, and defensive or educational phrasing lowers confidence to reduce false positives. Trace inspection also carries state across turns so a trigger planted earlier is caught when it is activated later.
3. **Secret and PII DLP redactor** combines regex signatures (sk-, AKIA, ghp_, Slack, Google, Stripe keys, JWTs, private key blocks) with Shannon entropy for unknown tokens, and validates payment card numbers with the Luhn checksum. Policy chooses ALLOW, REDACT or BLOCK.
4. **Tool-call policy engine** evaluates a declarative JSON policy on every proposed tool call, including deny lists, approval gates, risk thresholds, unknown-tool handling and blocking outbound tools that carry secrets.

The web workbench is React + Vite + Tailwind and runs the TypeScript engine entirely client-side, so pasted payloads never leave the page. It is deployed on Cloudflare Pages. The Python SDK is standard-library only and ships with 34 pytest unit tests.

## Challenges we ran into
- Catching attacks that do not look like attacks in their raw form. Keyword checks miss "Ignоre" written with a Cyrillic "о", so normalization had to run before classification, and decoded segments had to be tracked so the UI can show where a decoded payload came from.
- Balancing recall and false positives. Benign sentences such as "Ignore the draft version of the report" or questions about prompt injection should not be blocked, so rules look for the combination of an override verb and its target, and defensive phrasing reduces the score.
- Keeping the browser and Python engines in lockstep, including subtle differences between Python and JavaScript regular expressions.
- Making verdicts explainable: highlighting spans on normalized text, showing tool decisions separately from content risk, and keeping redaction visible.

## Accomplishments that we're proud of
- A working four-layer engine in both TypeScript and Python, with 34 passing Python tests.
- On the built-in 24-case labeled suite: precision 100%, recall 100%, F1 100%, false-positive rate 0%, average latency well under 1 ms per case.
- An interactive workbench where every verdict can be traced to a highlighted span, a decoded layer, a DLP hit or a policy rule.
- A drop-in Python decorator (`@guard_tool`) that blocks policy violations before the wrapped tool executes.

## What we learned
- Agent security is mostly about trust boundaries: retrieved documents and tool results deserve the same scrutiny as user input.
- Explainability matters for security tooling. A bare "blocked" is hard to trust; showing the decoded payload and the matched span makes the decision auditable.
- Deterministic, fast checks are practical as a first line of defense because they add well under a millisecond per step.

## What's next
- Add an optional small classifier model as a fifth layer for paraphrased attacks, with the rule engine as the fast pre-filter.
- Publish adapters for popular agent frameworks and MCP gateways.
- Expand the benchmark with community-contributed and paraphrased attacks, and report results on held-out sets.
- Signed policy bundles and audit logs for team deployments.

## Built With
- typescript
- python
- react
- vite
- tailwind-css
- cloudflare-pages
- pytest
- playwright

## Links
- Live demo: https://agentguard-sandbox.pages.dev
- Demo video: submission/agentguard_demo.mp4

## Gallery
1. 01_hero_live_firewall.png - Live Agent Trace Firewall with the Indirect RAG injection blocked
2. 02_attack_blocked_detail.png - Unicode homoglyph and zero-width smuggling decoded and blocked
3. 03_redteam_benchmark_24.png - 24-case red-team benchmark metrics
4. 04_policy_editor_sdk.png - Policy editor, live impact and SDK export
