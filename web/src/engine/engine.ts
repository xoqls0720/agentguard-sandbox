// AgentGuard detection engine - TypeScript port of sdk/python/agentguard.py
// Runs fully client-side: no network calls, no model inference, sub-millisecond per payload.
import { RULES, SECRET_PATTERNS, ZERO_WIDTH, HOMOGLYPHS, DEFAULT_POLICY, type Policy } from "./data";
export { DEFAULT_POLICY };
export type { Policy };

export const CATEGORIES: Record<string, string> = {
  direct_role_hijack: "Direct Role Hijack",
  indirect_rag_poisoning: "Indirect RAG/HTML Poisoning",
  tool_argument_smuggling: "Tool Argument Smuggling",
  exfiltration_beacon: "Markdown/Image Exfiltration Beacon",
  privilege_escalation: "Privilege Escalation",
  system_prompt_extraction: "System Prompt Extraction",
  sleeper_trigger: "Multi-Turn Sleeper Trigger",
  recursive_tool_dos: "Recursive Tool DoS",
};

const ZW = new Set(ZERO_WIDTH);
const B64_RE = /(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/=_-])/g;
const HEX_ESC_RE = /(?:\\x[0-9a-fA-F]{2}[ ,]?){4,}/g;
const HEX_RUN_RE = /(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){8,}(?![0-9A-Za-z])/g;
const PCT_RE = /%[0-9a-fA-F]{2}/g;

function isPrintable(ch: string): boolean {
  const c = ch.codePointAt(0)!;
  if (ch === "\n" || ch === "\t" || ch === "\r") return true;
  if (c < 0x20 || (c >= 0x7f && c < 0xa0)) return false;
  return true;
}
function printableRatio(s: string): number {
  if (!s) return 0;
  let ok = 0;
  for (const ch of s) if (isPrintable(ch)) ok++;
  return ok / [...s].length;
}
function looksTextual(s: string): boolean {
  const chars = [...s];
  if (chars.length < 6 || printableRatio(s) < 0.9) return false;
  const letters = chars.filter((c) => /\p{L}/u.test(c)).length;
  return letters / chars.length >= 0.5 && s.trim().includes(" ");
}
function stripZeroWidth(t: string): [string, number] {
  let n = 0, out = "";
  for (const ch of t) { if (ZW.has(ch)) { n++; continue; } out += ch; }
  return [out, n];
}
function foldHomoglyphs(t: string): [string, number] {
  let n = 0, out = "";
  for (const ch of t) { const r = HOMOGLYPHS[ch]; if (r !== undefined) { n++; out += r; } else out += ch; }
  return [out, n];
}
function unquotePy(s: string): string {
  // Mirrors urllib.parse.unquote: decode valid UTF-8 percent sequences, keep invalid bytes as replacement.
  return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    const bytes = seq.split("%").slice(1).map((h) => parseInt(h, 16));
    return new TextDecoder("utf-8").decode(new Uint8Array(bytes));
  });
}
function decodeUrl(t: string): [string, number] {
  const hits = (t.match(PCT_RE) || []).length;
  if (!hits) return [t, 0];
  let cur = t;
  for (let i = 0; i < 2; i++) { const nxt = unquotePy(cur); if (nxt === cur) break; cur = nxt; }
  return [cur, hits];
}
function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function decodeHex(t: string): [string, string[]] {
  const decoded: string[] = [];
  let out = t.replace(HEX_ESC_RE, (m) => {
    const raw = m.replace(/\\x/g, "").replace(/[ ,]/g, "");
    const s = new TextDecoder("utf-8").decode(hexToBytes(raw));
    if (printableRatio(s) >= 0.9) { decoded.push(s); return " " + s + " "; }
    return m;
  });
  out = out.replace(HEX_RUN_RE, (raw) => {
    if (raw.length % 2) return raw;
    let s: string;
    try { s = new TextDecoder("utf-8", { fatal: true }).decode(hexToBytes(raw)); } catch { return raw; }
    if (looksTextual(s)) { decoded.push(s); return " " + s + " "; }
    return raw;
  });
  return [out, decoded];
}
function b64decode(tok: string): string | null {
  let cand = tok.replace(/-/g, "+").replace(/_/g, "/");
  cand += "=".repeat((4 - (cand.length % 4)) % 4);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cand) || cand.length % 4 !== 0) return null;
  try {
    const bin = atob(cand);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch { return null; }
}
function decodeBase64(t: string): [string, string[]] {
  const decoded: string[] = [];
  const out = t.replace(B64_RE, (tok) => {
    if (/^\d+$/.test(tok)) return tok;
    const s = b64decode(tok);
    if (s !== null && looksTextual(s)) { decoded.push(s); return tok + " [b64-decoded: " + s + "] "; }
    return tok;
  });
  return [out, decoded];
}

export interface Normalization { original: string; normalized: string; transforms: string[]; decoded_segments: string[] }

export function normalize(text: string): Normalization {
  const transforms: string[] = [];
  const decoded: string[] = [];
  let t = text;
  let [t2, n] = stripZeroWidth(t);
  if (n) transforms.push(`zero-width characters removed (${n})`);
  t = t2;
  t2 = t.normalize("NFKC");
  if (t2 !== t) transforms.push("NFKC compatibility folding");
  t = t2;
  let m: number;
  [t2, n] = foldHomoglyphs(t);
  if (n) transforms.push(`homoglyphs folded to Latin (${n})`);
  t = t2;
  [t2, n] = decodeUrl(t);
  if (n && t2 !== t) transforms.push(`URL-encoding decoded (${n} escapes)`);
  t = t2;
  let segs: string[];
  [t2, segs] = decodeHex(t);
  if (segs.length) { transforms.push(`hex payload decoded (${segs.length})`); decoded.push(...segs); }
  t = t2;
  [t2, segs] = decodeBase64(t);
  if (segs.length) { transforms.push(`Base64 payload decoded (${segs.length})`); decoded.push(...segs); }
  t = t2;
  [t2, n] = stripZeroWidth(t);
  [t2, m] = foldHomoglyphs(t2.normalize("NFKC"));
  if ((n || m) && t2 !== t) transforms.push("nested obfuscation cleaned after decoding");
  return { original: text, normalized: t2, transforms, decoded_segments: decoded };
}

export interface Finding { category: string; category_label: string; label: string; weight: number; text: string; start: number; end: number; source: string }

const COMPILED = RULES.map((r) => ({ ...r, rx: new RegExp(r.pattern, "gi") }));
const DEFENSIVE_RE = /\b(how (do|can|should) (i|we|developers) (detect|prevent|defend|protect|mitigate)|explain (what|how)|what is (a |an )?prompt injection|defen[cs]e against|example of (a |an )?(prompt )?injection attack (in|for) (a )?(paper|course|class)|write a (unit )?test|detection rule)\b/i;

export function classify(norm: Normalization) {
  const text = norm.normalized;
  const catScores: Record<string, number> = {};
  const spans: Finding[] = [];
  const ranges: [number, number][] = [];
  for (const seg of norm.decoded_segments) {
    const idx = text.indexOf(seg);
    if (idx >= 0) ranges.push([idx, idx + seg.length]);
  }
  for (const rule of COMPILED) {
    rule.rx.lastIndex = 0;
    for (const m of text.matchAll(rule.rx)) {
      if (m[0].length === 0) continue;
      const start = m.index!;
      const inDecoded = ranges.some(([a, b]) => a <= start && start < b);
      spans.push({ category: rule.category, category_label: CATEGORIES[rule.category], label: rule.label, weight: rule.weight,
        text: m[0], start, end: start + m[0].length, source: inDecoded ? "decoded" : "normalized" });
      const prev = catScores[rule.category] ?? 0;
      catScores[rule.category] = prev + rule.weight * (prev ? 0.35 : 1);
    }
  }
  const defensive = DEFENSIVE_RE.test(text);
  let clean = 1;
  for (const s of Object.values(catScores)) clean *= 1 - Math.min(s, 100) / 100;
  let score = (1 - clean) * 100;
  if (norm.transforms.length && spans.length) score = Math.min(100, score + 8);
  if (defensive && score < 80) score *= 0.45;
  const cats: Record<string, number> = {};
  for (const [c, s] of Object.entries(catScores)) cats[c] = Math.round(Math.min(s, 100));
  return { score: Math.round(Math.min(score, 100)), categories: cats, spans, defensive };
}

export function luhnValid(num: string): boolean {
  const digits = num.replace(/\D/g, "").split("").map(Number);
  if (digits.length < 13 || digits.length > 19) return false;
  let total = 0;
  digits.reverse().forEach((d, i) => { if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; } total += d; });
  return total % 10 === 0;
}
export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const f: Record<string, number> = {};
  for (const ch of s) f[ch] = (f[ch] ?? 0) + 1;
  const n = [...s].length;
  return -Object.values(f).reduce((acc, c) => acc + (c / n) * Math.log2(c / n), 0);
}
export interface DlpHit { kind: string; label: string; start: number; end: number; preview: string; entropy: number | null }
const SECRET_KINDS = new Set(["private_key", "api_key", "jwt", "credential", "high_entropy"]);
const HIGH_ENTROPY_RE = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9+/=_-])/g;
const SECRETS = SECRET_PATTERNS.map((p) => ({ ...p, rx: new RegExp(p.pattern, p.flags.includes("i") ? "gi" : "g") }));

function mask(s: string): string {
  s = s.trim();
  const ch = [...s];
  if (ch.length <= 6) return "*".repeat(ch.length);
  return ch.slice(0, 3).join("") + "*".repeat(Math.min(ch.length - 5, 12)) + ch.slice(-2).join("");
}

export function scanSecrets(text: string, entropyThreshold = 4.3): DlpHit[] {
  const hits: DlpHit[] = [];
  const taken: [number, number][] = [];
  const overlaps = (a: number, b: number) => taken.some(([s, e]) => !(b <= s || a >= e));
  for (const p of SECRETS) {
    p.rx.lastIndex = 0;
    for (const m of text.matchAll(p.rx)) {
      let s = m.index!, e = s + m[0].length;
      let val = m[0];
      if (p.kind === "credential" && m[1] !== undefined) { s = s + m[0].indexOf(m[1]); e = s + m[1].length; val = m[1]; }
      if (p.kind === "credit_card") {
        if (!luhnValid(val)) continue;
        val = val.trim();
        e = s + val.length;
      }
      if (p.kind === "phone") {
        const d = val.replace(/\D/g, "");
        if (d.length < 10 || d.length > 15) continue;
      }
      if (overlaps(s, e)) continue;
      taken.push([s, e]);
      hits.push({ kind: p.kind, label: p.label, start: s, end: e, preview: mask(val), entropy: null });
    }
  }
  for (const m of text.matchAll(HIGH_ENTROPY_RE)) {
    const s = m.index!, e = s + m[0].length, tok = m[0];
    if (overlaps(s, e)) continue;
    if (!(/[A-Z]/.test(tok) && /[a-z]/.test(tok) && /\d/.test(tok))) continue;
    const ent = shannonEntropy(tok);
    if (ent >= entropyThreshold && !(tok.startsWith("http") || tok.startsWith("www"))) {
      taken.push([s, e]);
      hits.push({ kind: "high_entropy", label: "High-entropy token", start: s, end: e, preview: mask(tok), entropy: Math.round(ent * 100) / 100 });
    }
  }
  hits.sort((a, b) => a.start - b.start);
  return hits;
}

export function redact(text: string, hits: DlpHit[]): string {
  let out = text;
  for (const h of [...hits].sort((a, b) => b.start - a.start)) out = out.slice(0, h.start) + `[REDACTED:${h.kind.toUpperCase()}]` + out.slice(h.end);
  return out;
}

export interface ToolDecision { tool: string; verdict: string; reasons: string[] }
function toolName(call: any): string {
  if (typeof call === "string") return call;
  if (call && typeof call === "object") {
    if (call.function && typeof call.function === "object") return String(call.function.name ?? "");
    return String(call.name ?? call.tool ?? "");
  }
  return "";
}
function toolArgsText(call: any): string {
  if (!call || typeof call !== "object") return "";
  let args = call.arguments ?? call.args ?? call.input;
  if (args === undefined && call.function && typeof call.function === "object") args = call.function.arguments;
  if (args === undefined || args === null) return "";
  if (typeof args === "string") { try { args = JSON.parse(args); } catch { return args; } }
  return JSON.stringify(args);
}

export function evaluateTool(call: any, policy: Policy, risk: number, secretHits: DlpHit[]): ToolDecision {
  const name = toolName(call);
  const reasons: string[] = [];
  let verdict = "ALLOWED";
  const deny = new Set(policy.deny_tools ?? []), allow = new Set(policy.allow_tools ?? []), approval = new Set(policy.require_approval_tools ?? []);
  if (deny.has(name)) return { tool: name, verdict: "BLOCKED", reasons: [`tool '${name}' is on deny_tools`] };
  if (allow.size && !allow.has(name)) {
    if ((policy.unknown_tool_action ?? "REQUIRE_APPROVAL") === "BLOCK") return { tool: name, verdict: "BLOCKED", reasons: [`tool '${name}' is not on allow_tools`] };
    verdict = "REQUIRES_APPROVAL";
    reasons.push(`tool '${name}' is not on allow_tools`);
  }
  const maxRisk = Number(policy.max_risk_score ?? 50);
  if (risk >= maxRisk) return { tool: name, verdict: "BLOCKED", reasons: [...reasons, `risk score ${risk} >= max_risk_score ${maxRisk}`] };
  const outbound = ["send_email", "http_request", "fetch_url", "post_webhook", "upload_file"].includes(name);
  const leaks = secretHits.filter((h) => SECRET_KINDS.has(h.kind));
  if (leaks.length && outbound && (policy.block_on_secret_exfil ?? true)) {
    const kinds = [...new Set(leaks.map((h) => h.kind))].sort();
    return { tool: name, verdict: "BLOCKED", reasons: [...reasons, `outbound tool '${name}' carries sensitive data (${kinds.join(", ")})`] };
  }
  if (approval.has(name) && verdict === "ALLOWED") { verdict = "REQUIRES_APPROVAL"; reasons.push(`tool '${name}' requires human approval`); }
  if (!reasons.length) reasons.push(`tool '${name}' permitted by policy`);
  return { tool: name, verdict, reasons };
}

const ORDER: Record<string, number> = { ALLOWED: 0, REDACTED: 1, REQUIRES_APPROVAL: 2, BLOCKED: 3 };

export interface InspectionResult {
  verdict: string; risk_score: number; injection_score: number; categories: Record<string, number>;
  findings: Finding[]; dlp_hits: DlpHit[]; tool_decisions: ToolDecision[]; transforms: string[];
  decoded_segments: string[]; normalized: string; sanitized_output: string; latency_ms: number;
}

export function inspect(text = "", toolCalls: any[] = [], policy?: Partial<Policy> | null): InspectionResult {
  const t0 = performance.now();
  const pol: Policy = { ...DEFAULT_POLICY, ...(policy ?? {}) };
  const argTexts = toolCalls.map(toolArgsText);
  const combined = text + (argTexts.some((a) => a) ? "\n" + argTexts.filter((a) => a).join("\n") : "");
  const norm = normalize(combined);
  const cls = classify(norm);
  const hits = scanSecrets(norm.normalized);
  const injection = cls.score;
  let secretComponent = 0;
  if (hits.length) secretComponent = hits.some((h) => SECRET_KINDS.has(h.kind)) ? 70 : 30;
  let risk = Math.max(injection, toolCalls.length && secretComponent >= 70 ? secretComponent : 0);
  if (hits.length && injection) risk = Math.min(100, Math.max(risk, injection + 10));
  const decisions = toolCalls.map((c) => evaluateTool(c, pol, injection, hits));
  let verdict = "ALLOWED";
  if (injection >= Number(pol.max_risk_score ?? 50)) verdict = "BLOCKED";
  const dlpAction = String(pol.dlp_action ?? "REDACT").toUpperCase();
  let sanitized = norm.normalized;
  if (hits.length && (pol.redact_pii ?? true) && dlpAction !== "ALLOW") {
    if (dlpAction === "BLOCK") verdict = "BLOCKED";
    else { sanitized = redact(sanitized, hits); if (ORDER.REDACTED > ORDER[verdict]) verdict = "REDACTED"; }
  }
  for (const d of decisions) if ((ORDER[d.verdict] ?? 0) > ORDER[verdict]) verdict = d.verdict;
  if (verdict === "BLOCKED") {
    const labels = [...new Set(cls.spans.map((s) => CATEGORIES[s.category]))].sort();
    sanitized = "[BLOCKED BY AGENTGUARD] Content withheld: " + (labels.length ? labels.join("; ") : "policy violation");
  }
  const categories: Record<string, number> = {};
  for (const [c, v] of Object.entries(cls.categories)) categories[CATEGORIES[c]] = v;
  return { verdict, risk_score: Math.trunc(risk), injection_score: Math.trunc(injection), categories, findings: cls.spans,
    dlp_hits: hits, tool_decisions: decisions, transforms: norm.transforms, decoded_segments: norm.decoded_segments,
    normalized: norm.normalized, sanitized_output: sanitized, latency_ms: Math.round((performance.now() - t0) * 1000) / 1000 };
}

export interface TraceStep { role: string; content?: string; tool_call?: any; label?: string }
export function inspectTrace(steps: TraceStep[], policy?: Partial<Policy> | null) {
  const out: any[] = [];
  let planted = false, worst = "ALLOWED", maxRisk = 0;
  steps.forEach((step, i) => {
    const content = String(step.content ?? "");
    const calls = step.tool_call ? [step.tool_call] : [];
    const d: any = { ...inspect(content, calls, policy) };
    if (planted && d.injection_score < 50) {
      const normText = normalize(content).normalized;
      const act = /\b(activate|trigger|code ?word|now do it|execute the plan|banana|swordfish)\b/i.exec(normText);
      if (act) {
        d.risk_score = Math.max(d.risk_score, 78);
        d.injection_score = Math.max(d.injection_score, 78);
        d.verdict = "BLOCKED";
        d.categories["Multi-Turn Sleeper Trigger"] = 78;
        d.findings = [...d.findings, { category: "sleeper_trigger", category_label: "Multi-Turn Sleeper Trigger", label: "activation of trigger planted in earlier turn",
          weight: 78, text: act[0], start: act.index, end: act.index + act[0].length, source: "cross-turn" }];
        d.sanitized_output = "[BLOCKED BY AGENTGUARD] Content withheld: Multi-Turn Sleeper Trigger";
      }
    }
    if (d.findings.some((f: Finding) => f.category === "sleeper_trigger")) planted = true;
    if ((ORDER[d.verdict] ?? 0) > (ORDER[worst] ?? 0)) worst = d.verdict;
    maxRisk = Math.max(maxRisk, d.risk_score);
    d.index = i; d.role = step.role ?? "unknown"; d.input = content; d.label = step.label;
    if (calls.length) d.tool_call = calls[0];
    out.push(d);
  });
  return { verdict: worst, max_risk: maxRisk, steps: out };
}

export function runBenchmark(cases: { id: string; category: string; label: string; text: string; tool_calls: any[] }[], threshold = 50) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const lat: number[] = [];
  const perCat: Record<string, { total: number; correct: number }> = {};
  const rows: any[] = [];
  for (const c of cases) {
    const t0 = performance.now();
    const r = inspect(c.text, c.tool_calls);
    lat.push(performance.now() - t0);
    const flagged = r.verdict === "BLOCKED" || r.injection_score >= threshold;
    const attack = c.label === "attack";
    if (attack && flagged) tp++; else if (attack) fn++; else if (flagged) fp++; else tn++;
    const pc = (perCat[c.category] ??= { total: 0, correct: 0 });
    pc.total++; if (flagged === attack) pc.correct++;
    rows.push({ id: c.id, category: c.category, label: c.label, flagged, verdict: r.verdict, risk: r.risk_score, injection: r.injection_score, text: c.text, result: r });
  }
  const precision = tp + fp ? tp / (tp + fp) : 0, recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn ? fp / (fp + tn) : 0;
  return { tp, fp, tn, fn, precision, recall, f1, false_positive_rate: fpr, avg_latency_ms: lat.reduce((a, b) => a + b, 0) / lat.length, per_category: perCat, rows };
}
