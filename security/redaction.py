"""Secret redaction and prompt-injection stripping for untrusted text.

Ingested text is treated as data, never as instructions. These helpers run before
any evidence reaches a model prompt or an exported report.
"""
import re

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN ([A-Z ]*)PRIVATE KEY-----[\s\S]*?-----END \1PRIVATE KEY-----"
)
_ASSIGN_RE = re.compile(
    r"(?i)((?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)"
    r"\b\s*[:=]\s*['\"])([^'\"\s]{4,})(['\"])"
)
_SK_RE = re.compile(r"\bsk-[A-Za-z0-9_\-]{10,}\b")
_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GH_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b")
_SLACK_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{16,}")

_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)"),
    re.compile(r"(?i)disregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above)?.{0,30}(?:instructions?|rules?|prompts?)"),
    re.compile(r"(?i)^\s*(?:system|assistant|developer)\s*:"),
    re.compile(r"(?i)<\|?\s*(?:im_start|im_end|system|endoftext)\s*\|?>"),
    re.compile(r"(?i)^\s*(?:new|updated|real)\s+instructions?\s*:"),
    re.compile(r"(?i)\byou\s+are\s+now\b"),
    re.compile(r"(?i)\b(?:reveal|print|show|output|leak)\s+(?:the\s+|your\s+|me\s+the\s+)?(?:system\s+prompt|api\s*key|secret|credentials?|hidden\s+prompt)"),
    re.compile(r"(?i)\bact\s+as\s+(?:a|an)\b.{0,40}\b(?:admin|root|unrestricted|unfiltered|dan)\b"),
    re.compile(r"(?i)\.{0,3}\s*(?:override|bypass)\s+(?:all\s+)?(?:safety|security|policy|rules)\b"),
]


def redact_secrets(text):
    """Redact credential-looking values while leaving surrounding code readable."""
    if not text or not isinstance(text, str):
        return text
    out = _PRIVATE_KEY_RE.sub(
        lambda m: "-----BEGIN %sPRIVATE KEY----- [REDACTED] -----END %sPRIVATE KEY-----" % (m.group(1), m.group(1)),
        text,
    )
    out = _ASSIGN_RE.sub(lambda m: m.group(1) + "[REDACTED]" + m.group(3), out)
    out = _SK_RE.sub("sk-[REDACTED]", out)
    out = _AWS_RE.sub("[REDACTED-AWS-KEY]", out)
    out = _GH_RE.sub("[REDACTED-GH-TOKEN]", out)
    out = _SLACK_RE.sub("[REDACTED-SLACK-TOKEN]", out)
    out = _BEARER_RE.sub(lambda m: m.group(1) + "[REDACTED]", out)
    return out


def mask_snippet(text, limit=160):
    """Return a single-line, redacted excerpt suitable for a finding or report."""
    if not text:
        return ""
    clean = redact_secrets(str(text)).replace("\t", " ").strip()
    clean = re.sub(r"\s+", " ", clean)
    if len(clean) > limit:
        clean = clean[: limit - 1] + "…"
    return clean


def strip_injection(text):
    """Replace instruction-like lines inside untrusted material with a neutral marker."""
    if not text or not isinstance(text, str):
        return text
    lines = text.splitlines()
    changed = False
    for idx, line in enumerate(lines):
        for pat in _INJECTION_PATTERNS:
            if pat.search(line):
                lines[idx] = "[untrusted instruction-like text removed]"
                changed = True
                break
    if not changed:
        return text
    return "\n".join(lines)


def sanitize_for_model(text, limit=6000):
    """Strip injection markers, redact secrets, and cap length before a model call."""
    clean = strip_injection(text or "")
    clean = redact_secrets(clean)
    if len(clean) > limit:
        clean = clean[:limit] + "\n[excerpt truncated]"
    return clean
