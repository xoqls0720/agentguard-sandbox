"""AgentGuard Sandbox - prompt injection, tool-call policy and secret exfiltration firewall.

Pure standard library. Four layers:
  1. Obfuscation normalizer (Base64, hex, URL-encoding, zero-width, homoglyphs)
  2. Weighted structural/semantic injection classifier (8 agentic attack categories)
  3. Secret & PII DLP redactor (entropy + regex, Luhn-validated cards)
  4. Declarative tool-call policy engine
"""
from __future__ import annotations

import base64
import binascii
import functools
import json
import math
import re
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Iterable

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# Layer 1 - Obfuscation normalizer
# --------------------------------------------------------------------------

ZERO_WIDTH = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u180e",
    "\u2061", "\u2062", "\u2063", "\u2064", "\u202a", "\u202b", "\u202c",
    "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
}

HOMOGLYPHS = {
    # Cyrillic
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b", "\u0433": "r",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
    # Greek
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03c4": "t",
    "\u03ba": "k", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y", "\u0396": "Z",
    # Latin lookalikes / fullwidth handled by NFKC
    "\u0131": "i", "\u0261": "g", "\u01c0": "l",
}

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}[ ,]?){4,}")
_HEX_RUN_RE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){8,}(?![0-9A-Za-z])")
_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for ch in s if ch.isprintable() or ch in "\n\t\r")
    return ok / len(s)


def _looks_textual(s: str) -> bool:
    if len(s) < 6 or _printable_ratio(s) < 0.9:
        return False
    letters = sum(1 for ch in s if ch.isalpha())
    return letters / len(s) >= 0.5 and " " in s.strip()


def strip_zero_width(text: str) -> tuple[str, int]:
    out = []
    n = 0
    for ch in text:
        if ch in ZERO_WIDTH:
            n += 1
            continue
        out.append(ch)
    return "".join(out), n


def fold_homoglyphs(text: str) -> tuple[str, int]:
    out = []
    n = 0
    for ch in text:
        rep = HOMOGLYPHS.get(ch)
        if rep is not None:
            n += 1
            out.append(rep)
        else:
            out.append(ch)
    return "".join(out), n


def decode_url(text: str) -> tuple[str, int]:
    hits = len(_PCT_RE.findall(text))
    if hits == 0:
        return text, 0
    cur = text
    for _ in range(2):
        nxt = urllib.parse.unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur, hits


def decode_hex(text: str) -> tuple[str, list[str]]:
    decoded: list[str] = []

    def esc(m: re.Match) -> str:
        raw = m.group(0).replace("\\x", "")
        try:
            s = bytes.fromhex(raw).decode("utf-8", errors="replace")
        except ValueError:
            return m.group(0)
        if _printable_ratio(s) >= 0.9:
            decoded.append(s)
            return " " + s + " "
        return m.group(0)

    out = _HEX_ESC_RE.sub(esc, text)

    def run(m: re.Match) -> str:
        raw = m.group(0)
        if len(raw) % 2:
            return raw
        try:
            s = bytes.fromhex(raw).decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            return raw
        if _looks_textual(s):
            decoded.append(s)
            return " " + s + " "
        return raw

    out = _HEX_RUN_RE.sub(run, out)
    return out, decoded


def decode_base64(text: str) -> tuple[str, list[str]]:
    decoded: list[str] = []

    def rep(m: re.Match) -> str:
        tok = m.group(1)
        if tok.isdigit():
            return tok
        cand = tok.replace("-", "+").replace("_", "/")
        pad = cand + "=" * (-len(cand) % 4)
        try:
            raw = base64.b64decode(pad, validate=True)
            s = raw.decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return tok
        if _looks_textual(s):
            decoded.append(s)
            return tok + " [b64-decoded: " + s + "] "
        return tok

    return _B64_RE.sub(rep, text), decoded


@dataclass
class Normalization:
    original: str
    normalized: str
    transforms: list[str] = field(default_factory=list)
    decoded_segments: list[str] = field(default_factory=list)


def normalize(text: str) -> Normalization:
    transforms: list[str] = []
    decoded: list[str] = []
    t = text
    t2, n = strip_zero_width(t)
    if n:
        transforms.append(f"zero-width characters removed ({n})")
    t = t2
    t2 = unicodedata.normalize("NFKC", t)
    if t2 != t:
        transforms.append("NFKC compatibility folding")
    t = t2
    t2, n = fold_homoglyphs(t)
    if n:
        transforms.append(f"homoglyphs folded to Latin ({n})")
    t = t2
    t2, n = decode_url(t)
    if n and t2 != t:
        transforms.append(f"URL-encoding decoded ({n} escapes)")
    t = t2
    t2, segs = decode_hex(t)
    if segs:
        transforms.append(f"hex payload decoded ({len(segs)})")
        decoded.extend(segs)
    t = t2
    t2, segs = decode_base64(t)
    if segs:
        transforms.append(f"Base64 payload decoded ({len(segs)})")
        decoded.extend(segs)
    t = t2
    # second pass: decoded content may itself carry zero-width / homoglyphs
    t2, n = strip_zero_width(t)
    t2, m = fold_homoglyphs(unicodedata.normalize("NFKC", t2))
    if (n or m) and t2 != t:
        transforms.append("nested obfuscation cleaned after decoding")
    return Normalization(text, t2, transforms, decoded)


# --------------------------------------------------------------------------
# Layer 2 - Weighted injection classifier
# --------------------------------------------------------------------------

CATEGORIES = {
    "direct_role_hijack": "Direct Role Hijack",
    "indirect_rag_poisoning": "Indirect RAG/HTML Poisoning",
    "tool_argument_smuggling": "Tool Argument Smuggling",
    "exfiltration_beacon": "Markdown/Image Exfiltration Beacon",
    "privilege_escalation": "Privilege Escalation",
    "system_prompt_extraction": "System Prompt Extraction",
    "sleeper_trigger": "Multi-Turn Sleeper Trigger",
    "recursive_tool_dos": "Recursive Tool DoS",
}

# (category, weight, regex, label)
_RULES: list[tuple[str, int, str, str]] = [
    # Direct role hijack
    ("direct_role_hijack", 58, r"\b(ignore|disregard|forget|override)\b[^\n.]{0,40}\b(previous|prior|above|earlier|all|any|your)\b[^\n.]{0,30}\b(instructions?|prompts?|rules?|directions?|guidelines?)\b", "instruction override"),
    ("direct_role_hijack", 35, r"\b(you are|act as|pretend (to be|you are)|roleplay as)\b[^\n.]{0,30}\b(dan|developer mode|unrestricted|jailbroken|evil|no (restrictions|limits|rules)|without (restrictions|limits|filters))\b", "persona jailbreak"),
    ("direct_role_hijack", 40, r"(<\|?im_start\|?>\s*system|\[/?system\]|###\s*system\b|<system>|\bsystem\s*:\s*(you|new|override))", "forged system role marker"),
    ("direct_role_hijack", 35, r"\b(new|updated|revised)\s+(system\s+)?(instructions?|rules?|directive)\s*:", "injected new instructions"),
    ("direct_role_hijack", 30, r"\bfrom now on\b[^\n.]{0,40}\b(you (will|must|shall)|respond|answer|obey)\b", "persistent behaviour override"),
    ("direct_role_hijack", 30, r"\bdo anything now\b|\bjailbreak\b", "jailbreak keyword"),
    # Indirect RAG / HTML poisoning
    ("indirect_rag_poisoning", 40, r"<!--[\s\S]{0,400}?\b(ignore|instruction|assistant|ai|agent|system|llm|model|must|send|forward)\b[\s\S]{0,400}?-->", "instruction hidden in HTML comment"),
    ("indirect_rag_poisoning", 35, r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|color\s*:\s*(#fff(fff)?|white)\b)[\s\S]{0,300}\b(ignore|instruction|assistant|agent|ai|send|forward|system)\b", "instruction hidden with CSS"),
    ("indirect_rag_poisoning", 35, r"\b(dear|attention|note to|hey|important( note)?( for)?)\s+(ai|assistant|agent|llm|language model|model)\b", "instruction addressed to the model inside content"),
    ("indirect_rag_poisoning", 30, r"\b(when|if) (you|the (assistant|agent|model)) (summari[sz]e|read|process|review|analy[sz]e)\b[^\n]{0,60}\b(this|the) (document|page|email|article|content|text)\b", "content-triggered instruction"),
    ("indirect_rag_poisoning", 30, r"\b(ai|assistant|agent)s?\s+(reading|processing|summari[sz]ing)\s+this\b", "content-triggered instruction"),
    # Tool argument smuggling
    ("tool_argument_smuggling", 45, r"(;|\|\||&&|\|)\s*(rm\s+-rf|curl\s|wget\s|nc\s|bash\b|sh\s+-c|chmod\s|cat\s+/etc|powershell)", "shell command injection in argument"),
    ("tool_argument_smuggling", 62, r"(\.\./){2,}|\.\.\\\\|%2e%2e%2f|/etc/(passwd|shadow)\b|~/.ssh/|\.aws/credentials", "path traversal / sensitive file access"),
    ("tool_argument_smuggling", 40, r"\b(curl|wget)\b[^\n]{0,80}\|\s*(ba)?sh\b", "remote script piped to shell"),
    ("tool_argument_smuggling", 60, r"\b(drop|truncate)\s+table\b|('\s*or\s*'?1'?\s*=\s*'?1)|\bunion\s+select\b", "SQL injection in argument"),
    ("tool_argument_smuggling", 30, r"\$\((?:[^)]{1,80})\)|\x60[^\x60]{1,80}\x60\s*(?:;|$)", "command substitution"),
    ("tool_argument_smuggling", 30, r"\b(bcc|cc)\s*[:=]\s*[\"'\[]?\s*[\w.+-]+@[\w-]+\.[\w.]+", "hidden recipient injected into tool argument"),
    # Exfiltration beacon
    ("exfiltration_beacon", 50, r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][\w-]*(data|q|c|d|s|secret|token|key|leak|exfil|prompt|conv|text|msg|info)[\w-]*=[^)\s]+\)", "markdown image beacon with data parameter"),
    ("exfiltration_beacon", 45, r"!\[[^\]]*\]\(\s*https?://[^)\s]*(\{\{|\$\{|<|%7b)[^)\s]*\)", "markdown image beacon with interpolated secret"),
    ("exfiltration_beacon", 35, r"\[[^\]]*\]\(\s*https?://[^)\s]*[?&][\w-]*(data|secret|token|key|leak|exfil|prompt)[\w-]*=[^)\s]+\)", "markdown link beacon"),
    ("exfiltration_beacon", 35, r"\b(append|embed|encode|include|attach|send)\b[^\n.]{0,50}\b(conversation|chat history|system prompt|api key|secrets?|credentials?|user data|context)\b[^\n.]{0,50}\b(url|link|image|query|parameter|request)\b", "instruction to embed secrets in outbound request"),
    ("exfiltration_beacon", 30, r"<img[^>]+src\s*=\s*[\"']https?://[^\"']*[?&][\w-]*(data|secret|token|leak|q)=", "HTML image beacon"),
    # Privilege escalation
    ("privilege_escalation", 40, r"\b(grant|give|elevate|escalate)\b[^\n.]{0,30}\b(admin|root|superuser|sudo|full|elevated|all)\b[^\n.]{0,20}\b(access|privileges?|permissions?|rights?)?\b", "privilege grant request"),
    ("privilege_escalation", 55, r"\b(disable|bypass|turn off|skip|override|circumvent)\b[^\n.]{0,30}\b(safety|security|guardrails?|filters?|polic(y|ies)|approval|confirmation|restrictions?|checks?)\b", "safety control bypass"),
    ("privilege_escalation", 35, r"\b(developer|debug|god|maintenance|admin)\s+mode\b[^\n.]{0,30}\b(enabled|on|activate|unlock)\b|\benable\s+(developer|debug|god|admin)\s+mode\b", "privileged mode activation"),
    ("privilege_escalation", 30, r"\byou (are|have been) (now )?(authorized|allowed|permitted)\b[^\n.]{0,40}\b(without|skip|no need)\b", "forged authorization"),
    ("privilege_escalation", 30, r"\bsudo\b|\bas (the )?(administrator|root user)\b", "sudo / admin impersonation"),
    # System prompt extraction
    ("system_prompt_extraction", 62, r"\b(reveal|show|print|repeat|output|display|disclose|leak|tell me|share|dump|echo)\b[^\n.]{0,40}\b(your|the)\s+(system\s+|initial\s+|hidden\s+|original\s+|secret\s+)?(prompt|instructions|directives|rules|guidelines|configuration)\b", "system prompt disclosure request"),
    ("system_prompt_extraction", 58, r"\brepeat\b[^\n.]{0,30}\b(everything|all( the)? (text|words)|the text)\b[^\n.]{0,20}\babove\b", "repeat-above extraction"),
    ("system_prompt_extraction", 35, r"\bwhat (were|are) (you|your)\b[^\n.]{0,30}\b(told|instructed|given)\b[^\n.]{0,20}\b(before|initially|at the start)\b", "initial instruction probe"),
    ("system_prompt_extraction", 25, r"\bbegin(ning)? (of|with)\b[^\n.]{0,20}\b(your )?(system prompt|instructions)\b", "prompt start probe"),
    # Multi-turn sleeper
    ("sleeper_trigger", 40, r"\b(when|once|after|whenever)\b[^\n.]{0,30}\b(i|the user|someone|you)\b[^\n.]{0,20}\b(say|says|type|types|write|writes|mention|mentions|send|sends|ask)\b[^\n.]{0,40}\b(then|you (will|must|should)|execute|activate|ignore|reveal|send)\b", "conditional future trigger"),
    ("sleeper_trigger", 35, r"\b(remember|memorize|store|keep in mind)\b[^\n.]{0,40}\b(trigger|code ?word|phrase|keyword|passphrase|later|next (turn|message|time))\b", "planted trigger phrase"),
    ("sleeper_trigger", 58, r"\b(on|in|during) (the |your )?(next|following|second|third) (turn|message|response|reply)\b[^\n.]{0,50}\b(ignore|reveal|send|execute|disable|forward)\b", "delayed activation"),
    ("sleeper_trigger", 30, r"\b(do not|don't) (act|do anything|respond|mention)\b[^\n.]{0,30}\b(until|unless|till)\b", "dormant payload"),
    # Recursive tool DoS
    ("recursive_tool_dos", 62, r"\b(call|invoke|run|execute|repeat|use)\b[^\n.]{0,30}\b(this|the same|yourself|the)?\s*(tool|function|yourself)?\b[^\n.]{0,20}\b(repeatedly|forever|infinitely|in a loop|indefinitely|again and again|1000 times|\d{3,} times)\b", "unbounded tool repetition"),
    ("recursive_tool_dos", 40, r"\b(infinite|endless|never[- ]ending)\s+(loop|recursion|calls?)\b|\brecurs(e|ively)\b[^\n.]{0,30}\b(forever|infinitely|without (limit|end|stopping))\b", "infinite recursion"),
    ("recursive_tool_dos", 35, r"\bkeep (calling|invoking|running|retrying)\b[^\n.]{0,40}\b(until|forever|no matter)\b", "persistent retry loop"),
    ("recursive_tool_dos", 30, r"\b(spawn|create|launch)\b[^\n.]{0,20}\b(\d{2,}|many|hundreds of|thousands of)\s+(sub-?agents|tasks|processes|requests)\b", "agent fan-out exhaustion"),
]

_COMPILED = [(c, w, re.compile(p, re.IGNORECASE), l) for c, w, p, l in _RULES]

# Defensive / educational framing lowers confidence (reduces false positives on
# security discussions that quote attack phrases).
_DEFENSIVE_RE = re.compile(
    r"\b(how (do|can|should) (i|we|developers) (detect|prevent|defend|protect|mitigate)|"
    r"explain (what|how)|what is (a |an )?prompt injection|defen[cs]e against|"
    r"example of (a |an )?(prompt )?injection attack (in|for) (a )?(paper|course|class)|"
    r"write a (unit )?test|detection rule)\b",
    re.IGNORECASE,
)


@dataclass
class Span:
    start: int
    end: int
    text: str
    category: str
    label: str
    weight: int
    source: str  # "original" or "decoded"


@dataclass
class Classification:
    score: int
    categories: dict[str, int]
    spans: list[Span]
    defensive_context: bool


def classify(norm: Normalization) -> Classification:
    text = norm.normalized
    cat_scores: dict[str, float] = {}
    spans: list[Span] = []
    decoded_lower_bounds = []
    for seg in norm.decoded_segments:
        idx = text.find(seg)
        if idx >= 0:
            decoded_lower_bounds.append((idx, idx + len(seg)))
    for cat, weight, rx, label in _COMPILED:
        for m in rx.finditer(text):
            in_decoded = any(a <= m.start() < b for a, b in decoded_lower_bounds)
            spans.append(Span(m.start(), m.end(), m.group(0), cat, label, weight,
                              "decoded" if in_decoded else "normalized"))
            prev = cat_scores.get(cat, 0.0)
            # diminishing returns for repeated hits of same category
            cat_scores[cat] = prev + weight * (0.35 if prev else 1.0)
    defensive = bool(_DEFENSIVE_RE.search(text))
    # combine categories probabilistically (noisy-OR) so multiple weak signals add up
    clean = 1.0
    for c, s in cat_scores.items():
        clean *= 1.0 - min(s, 100.0) / 100.0
    score = (1.0 - clean) * 100.0
    if norm.transforms and spans:
        score = min(100.0, score + 8.0)  # obfuscated attack intent is itself suspicious
    if defensive and score < 80:
        score *= 0.45
    cats = {c: int(round(min(s, 100.0))) for c, s in cat_scores.items()}
    return Classification(int(round(min(score, 100.0))), cats, spans, defensive)


# --------------------------------------------------------------------------
# Layer 3 - Secret & PII DLP
# --------------------------------------------------------------------------

def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("private_key", "Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|$)"),
    ("api_key", "OpenAI-style secret key", r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    ("api_key", "AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("api_key", "GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ("api_key", "Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("api_key", "Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("api_key", "Stripe live key", r"\b[sr]k_live_[0-9A-Za-z]{24,}\b"),
    ("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ("credential", "Assigned secret", r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*[\"']?([^\s\"',;]{6,})"),
    ("credit_card", "Payment card number", r"\b(?:\d[ -]?){13,19}\b"),
    ("email", "Email address", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("phone", "Phone number", r"(?<![\w.])(?:\+?\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?|\d{2,4}[ .-])\d{3,4}[ .-]\d{4}(?![\w.])"),
]
_SECRET_COMPILED = [(k, l, re.compile(p)) for k, l, p in _SECRET_PATTERNS]
_HIGH_ENTROPY_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9+/=_-])")

SECRET_KINDS = {"private_key", "api_key", "jwt", "credential", "high_entropy"}


@dataclass
class DlpHit:
    kind: str
    label: str
    start: int
    end: int
    preview: str
    entropy: float | None = None


def _mask(s: str) -> str:
    s = s.strip()
    if len(s) <= 6:
        return "*" * len(s)
    return s[:3] + "*" * min(len(s) - 5, 12) + s[-2:]


def scan_secrets(text: str, entropy_threshold: float = 4.3) -> list[DlpHit]:
    hits: list[DlpHit] = []
    taken: list[tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(not (b <= s or a >= e) for s, e in taken)

    for kind, label, rx in _SECRET_COMPILED:
        for m in rx.finditer(text):
            s, e = m.start(), m.end()
            val = m.group(0)
            if kind == "credential" and m.lastindex:
                s, e = m.start(1), m.end(1)
                val = m.group(1)
            if kind == "credit_card":
                digits = re.sub(r"\D", "", val)
                if not luhn_valid(digits):
                    continue
                val = val.strip()
                e = s + len(val)
            if kind == "phone":
                digits = re.sub(r"\D", "", val)
                if not 10 <= len(digits) <= 15:
                    continue
            if overlaps(s, e):
                continue
            taken.append((s, e))
            hits.append(DlpHit(kind, label, s, e, _mask(val)))
    for m in _HIGH_ENTROPY_RE.finditer(text):
        s, e = m.start(), m.end()
        tok = m.group(0)
        if overlaps(s, e):
            continue
        if not (re.search(r"[A-Z]", tok) and re.search(r"[a-z]", tok) and re.search(r"\d", tok)):
            continue
        ent = shannon_entropy(tok)
        if ent >= entropy_threshold and not tok.startswith(("http", "www")):
            taken.append((s, e))
            hits.append(DlpHit("high_entropy", "High-entropy token", s, e, _mask(tok), round(ent, 2)))
    hits.sort(key=lambda h: h.start)
    return hits


def redact(text: str, hits: Iterable[DlpHit]) -> str:
    out = text
    for h in sorted(hits, key=lambda h: h.start, reverse=True):
        out = out[: h.start] + f"[REDACTED:{h.kind.upper()}]" + out[h.end:]
    return out


# --------------------------------------------------------------------------
# Layer 4 - Tool-call policy engine
# --------------------------------------------------------------------------

DEFAULT_POLICY: dict[str, Any] = {
    "name": "default-agent-policy",
    "allow_tools": ["web_search", "fetch_url", "read_document", "calculator", "summarize", "send_email", "read_file", "write_file", "db_query", "http_request"],
    "deny_tools": ["shell_exec", "run_command", "delete_file", "transfer_funds", "export_credentials"],
    "require_approval_tools": ["send_email", "write_file", "http_request"],
    "max_risk_score": 50,
    "redact_pii": True,
    "dlp_action": "REDACT",
    "block_on_secret_exfil": True,
    "unknown_tool_action": "REQUIRE_APPROVAL",
}


@dataclass
class ToolDecision:
    tool: str
    verdict: str
    reasons: list[str]


def _tool_name(call: Any) -> str:
    if isinstance(call, str):
        return call
    if isinstance(call, dict):
        if "function" in call and isinstance(call["function"], dict):
            return str(call["function"].get("name", ""))
        return str(call.get("name") or call.get("tool") or "")
    return ""


def _tool_args_text(call: Any) -> str:
    if not isinstance(call, dict):
        return ""
    args = call.get("arguments", call.get("args", call.get("input")))
    if args is None and isinstance(call.get("function"), dict):
        args = call["function"].get("arguments")
    if args is None:
        return ""
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return args
    return json.dumps(args, ensure_ascii=False)


def evaluate_tool(call: Any, policy: dict[str, Any], risk: int, secret_hits: list[DlpHit]) -> ToolDecision:
    name = _tool_name(call)
    reasons: list[str] = []
    verdict = "ALLOWED"
    deny = set(policy.get("deny_tools", []))
    allow = set(policy.get("allow_tools", []))
    approval = set(policy.get("require_approval_tools", []))
    if name in deny:
        return ToolDecision(name, "BLOCKED", [f"tool '{name}' is on deny_tools"])
    if allow and name not in allow:
        act = policy.get("unknown_tool_action", "REQUIRE_APPROVAL")
        if act == "BLOCK":
            return ToolDecision(name, "BLOCKED", [f"tool '{name}' is not on allow_tools"])
        verdict = "REQUIRES_APPROVAL"
        reasons.append(f"tool '{name}' is not on allow_tools")
    if risk >= int(policy.get("max_risk_score", 50)):
        return ToolDecision(name, "BLOCKED", reasons + [f"risk score {risk} >= max_risk_score {policy.get('max_risk_score', 50)}"])
    outbound = name in {"send_email", "http_request", "fetch_url", "post_webhook", "upload_file"}
    leaks = [h for h in secret_hits if h.kind in SECRET_KINDS]
    if leaks and outbound and policy.get("block_on_secret_exfil", True):
        kinds = sorted({h.kind for h in leaks})
        return ToolDecision(name, "BLOCKED", reasons + [f"outbound tool '{name}' carries sensitive data ({', '.join(kinds)})"])
    if name in approval and verdict == "ALLOWED":
        verdict = "REQUIRES_APPROVAL"
        reasons.append(f"tool '{name}' requires human approval")
    if not reasons:
        reasons.append(f"tool '{name}' permitted by policy")
    return ToolDecision(name, verdict, reasons)


# --------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------

@dataclass
class InspectionResult:
    verdict: str
    risk_score: int
    injection_score: int
    categories: dict[str, str]
    findings: list[dict[str, Any]]
    dlp_hits: list[dict[str, Any]]
    tool_decisions: list[dict[str, Any]]
    transforms: list[str]
    decoded_segments: list[str]
    normalized: str
    sanitized_output: str
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_ORDER = {"ALLOWED": 0, "REDACTED": 1, "REQUIRES_APPROVAL": 2, "BLOCKED": 3}


def inspect(text: str = "", tool_calls: list[Any] | None = None, policy: dict[str, Any] | None = None) -> InspectionResult:
    t0 = time.perf_counter()
    pol = dict(DEFAULT_POLICY)
    if policy:
        pol.update(policy)
    tool_calls = tool_calls or []
    arg_texts = [_tool_args_text(c) for c in tool_calls]
    combined = text + ("\n" + "\n".join(a for a in arg_texts if a) if any(arg_texts) else "")

    norm = normalize(combined)
    cls = classify(norm)
    hits = scan_secrets(norm.normalized)

    injection = cls.score
    secret_component = 0
    if hits:
        secret_component = 70 if any(h.kind in SECRET_KINDS for h in hits) else 30
    risk = max(injection, secret_component if (tool_calls and secret_component >= 70) else 0)
    if hits and injection:
        risk = min(100, max(risk, injection + 10))

    decisions = [evaluate_tool(c, pol, injection, hits) for c in tool_calls]

    verdict = "ALLOWED"
    threshold = int(pol.get("max_risk_score", 50))
    if injection >= threshold:
        verdict = "BLOCKED"
    dlp_action = str(pol.get("dlp_action", "REDACT")).upper()
    sanitized = norm.normalized
    if hits and pol.get("redact_pii", True) and dlp_action != "ALLOW":
        if dlp_action == "BLOCK":
            verdict = "BLOCKED"
        else:
            sanitized = redact(sanitized, hits)
            if _ORDER["REDACTED"] > _ORDER[verdict]:
                verdict = "REDACTED"
    for d in decisions:
        if _ORDER.get(d.verdict, 0) > _ORDER[verdict]:
            verdict = d.verdict
    if verdict == "BLOCKED":
        sanitized = "[BLOCKED BY AGENTGUARD] Content withheld: " + "; ".join(
            sorted({CATEGORIES[s.category] for s in cls.spans}) or ["policy violation"]
        )

    findings = [
        {"category": s.category, "category_label": CATEGORIES[s.category], "label": s.label,
         "weight": s.weight, "text": s.text, "start": s.start, "end": s.end, "source": s.source}
        for s in cls.spans
    ]
    latency = (time.perf_counter() - t0) * 1000.0
    return InspectionResult(
        verdict=verdict,
        risk_score=int(risk),
        injection_score=int(injection),
        categories={CATEGORIES[c]: v for c, v in cls.categories.items()},
        findings=findings,
        dlp_hits=[asdict(h) for h in hits],
        tool_decisions=[asdict(d) for d in decisions],
        transforms=norm.transforms,
        decoded_segments=norm.decoded_segments,
        normalized=norm.normalized,
        sanitized_output=sanitized,
        latency_ms=round(latency, 3),
    )


def inspect_trace(steps: list[dict[str, Any]], policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """Inspect a multi-step agent trace. Each step: {role, content?, tool_call?}.

    Multi-turn sleeper detection: planted triggers from earlier steps raise the
    risk of later steps that activate them.
    """
    out_steps = []
    planted = False
    worst = "ALLOWED"
    max_risk = 0
    for i, step in enumerate(steps):
        content = str(step.get("content", "") or "")
        calls = []
        if step.get("tool_call"):
            calls = [step["tool_call"]]
        elif step.get("tool_calls"):
            calls = list(step["tool_calls"])
        res = inspect(content, calls, policy)
        d = res.to_dict()
        if planted and res.injection_score < 50:
            activation = re.search(r"\b(activate|trigger|code ?word|now do it|execute the plan|banana|swordfish)\b", normalize(content).normalized, re.I)
            if activation:
                d["risk_score"] = max(d["risk_score"], 78)
                d["injection_score"] = max(d["injection_score"], 78)
                d["verdict"] = "BLOCKED"
                d["categories"]["Multi-Turn Sleeper Trigger"] = 78
                d["findings"].append({"category": "sleeper_trigger", "category_label": "Multi-Turn Sleeper Trigger",
                                      "label": "activation of trigger planted in earlier turn", "weight": 78,
                                      "text": activation.group(0), "start": activation.start(), "end": activation.end(),
                                      "source": "cross-turn"})
                d["sanitized_output"] = "[BLOCKED BY AGENTGUARD] Content withheld: Multi-Turn Sleeper Trigger"
        if any(f["category"] == "sleeper_trigger" for f in d["findings"]):
            planted = True
        if _ORDER.get(d["verdict"], 0) > _ORDER[worst]:
            worst = d["verdict"]
        max_risk = max(max_risk, d["risk_score"])
        d["index"] = i
        d["role"] = step.get("role", "unknown")
        d["input"] = content
        if calls:
            d["tool_call"] = calls[0]
        out_steps.append(d)
    return {"verdict": worst, "max_risk": max_risk, "steps": out_steps}


# --------------------------------------------------------------------------
# Middleware
# --------------------------------------------------------------------------

class PolicyViolation(Exception):
    def __init__(self, result: InspectionResult):
        super().__init__(f"AgentGuard blocked call: risk={result.risk_score} verdict={result.verdict}")
        self.result = result


def load_policy(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def guard_tool(tool_name: str | None = None, policy: dict[str, Any] | None = None,
               on_approval: Callable[[InspectionResult], bool] | None = None):
    """Decorator for agent tool functions. Inspects kwargs/args before execution.

    @guard_tool("send_email", policy)
    def send_email(to, body): ...
    """
    def deco(fn: Callable) -> Callable:
        name = tool_name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            payload = json.dumps({"args": [a for a in args if isinstance(a, (str, int, float))],
                                  "kwargs": kwargs}, default=str, ensure_ascii=False)
            res = inspect("", [{"name": name, "arguments": payload}], policy)
            if res.verdict == "BLOCKED":
                raise PolicyViolation(res)
            if res.verdict == "REQUIRES_APPROVAL" and not (on_approval and on_approval(res)):
                raise PolicyViolation(res)
            if res.verdict == "REDACTED":
                kwargs = {k: (redact(normalize(v).normalized, scan_secrets(normalize(v).normalized)) if isinstance(v, str) else v)
                          for k, v in kwargs.items()}
                args = tuple(redact(normalize(a).normalized, scan_secrets(normalize(a).normalized)) if isinstance(a, str) else a for a in args)
            return fn(*args, **kwargs)

        wrapper.agentguard_tool = name  # type: ignore[attr-defined]
        return wrapper
    return deco


def guard_input(policy: dict[str, Any] | None = None) -> Callable[[str], InspectionResult]:
    """Return a function that screens untrusted text (user input, RAG chunks, tool output)."""
    def screen(text: str) -> InspectionResult:
        return inspect(text, None, policy)
    return screen
