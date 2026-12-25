"""Deterministic pattern rulesets for the pattern_scan tool and rule-based code analysis."""
import re

from security.redaction import mask_snippet

RULES = [
    {
        "id": "SEC-001", "control_ref": "CODE-03", "severity": "high",
        "title": "Hard-coded credential in source",
        "pattern": r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)\b\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
        "rulesets": ["code", "secrets"],
        "rationale": "A credential-looking literal is embedded directly in the source. Anyone with repository access can read and reuse it.",
        "remediation": "Remove the literal, rotate the credential immediately, load it from a vault or environment at runtime, and purge it from history.",
    },
    {
        "id": "SEC-002", "control_ref": "CODE-03", "severity": "critical",
        "title": "Private key material in source",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        "rulesets": ["code", "secrets"],
        "rationale": "A private key block is present in the reviewed tree.",
        "remediation": "Revoke and re-issue the key pair, remove the private key from source and history, and store keys in a managed secret store.",
    },
    {
        "id": "SEC-003", "control_ref": "CODE-03", "severity": "critical",
        "title": "Cloud access key identifier in source",
        "pattern": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        "rulesets": ["code", "secrets"],
        "rationale": "A cloud provider access key identifier is hard-coded. Combined with its secret it grants programmatic access.",
        "remediation": "Disable the access key, rotate it, move to short-lived role credentials and enable leak detection.",
    },
    {
        "id": "SEC-004", "control_ref": "CODE-03", "severity": "critical",
        "title": "Provider API token in source",
        "pattern": r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b",
        "rulesets": ["code", "secrets"],
        "rationale": "A provider-issued API token is committed in source.",
        "remediation": "Revoke the token, issue a replacement stored outside source, and add secret scanning to the pipeline.",
    },
    {
        "id": "INJ-001", "control_ref": "CODE-01", "severity": "high",
        "title": "Dynamic code execution (eval/exec)",
        "pattern": r"\b(?:eval|exec)\s*\(",
        "rulesets": ["code", "injection"],
        "rationale": "eval/exec executes strings as code; if any part of the string is attacker-influenced this is direct code injection.",
        "remediation": "Replace dynamic evaluation with explicit parsing or dispatch tables; never pass untrusted input to eval/exec.",
    },
    {
        "id": "INJ-002", "control_ref": "CODE-01", "severity": "high",
        "title": "OS command execution with shell",
        "pattern": r"\bos\.system\s*\(|\bsubprocess\.(?:run|call|Popen|check_output)\([^\n]{0,160}shell\s*=\s*True",
        "rulesets": ["code", "injection"],
        "rationale": "A shell is invoked to run a command. Shell metacharacters in any argument become command injection.",
        "remediation": "Use argument vectors with shell=False, allow-list permitted commands, and validate every argument.",
    },
    {
        "id": "INJ-003", "control_ref": "CODE-01", "severity": "high",
        "title": "SQL query built by string concatenation",
        "pattern": r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]{0,120}(?:\.format\(|%\s*\(|['\"]\s*\+\s*\w|\$\{)",
        "rulesets": ["code", "injection"],
        "rationale": "A SQL statement is assembled from string fragments, the classic SQL injection sink.",
        "remediation": "Use parameterised queries / prepared statements; never interpolate values into SQL text.",
    },
    {
        "id": "INJ-004", "control_ref": "CODE-01", "severity": "medium",
        "title": "Untrusted HTML written to the DOM",
        "pattern": r"dangerouslySetInnerHTML|\.innerHTML\s*=",
        "rulesets": ["code", "injection"],
        "rationale": "HTML is injected directly into the DOM, enabling cross-site scripting when the content is attacker-influenced.",
        "remediation": "Render text via textContent, or sanitise HTML with a vetted allow-list sanitizer before insertion.",
    },
    {
        "id": "INJ-005", "control_ref": "CODE-01", "severity": "high",
        "title": "Server-side template built from a string",
        "pattern": r"\brender_template_string\s*\(",
        "rulesets": ["code", "injection"],
        "rationale": "Rendering a template from a runtime string enables server-side template injection.",
        "remediation": "Use file-based templates with auto-escaping and never build template source from user input.",
    },
    {
        "id": "AUTH-001", "control_ref": "CODE-02", "severity": "critical",
        "title": "JWT 'none' algorithm accepted",
        "pattern": r"(?i)algorithms?\s*[=:]\s*\[?\s*['\"]none['\"]",
        "rulesets": ["code", "auth"],
        "rationale": "Accepting the 'none' JWT algorithm lets an attacker forge tokens without a signature.",
        "remediation": "Pin the accepted algorithm allow-list to strong asymmetric algorithms and reject 'none'.",
    },
    {
        "id": "CRY-001", "control_ref": "CODE-04", "severity": "medium",
        "title": "Weak hash algorithm (MD5/SHA-1)",
        "pattern": r"hashlib\.(?:md5|sha1)\s*\(|createHash\(\s*['\"](?:md5|sha1)['\"]\s*\)",
        "rulesets": ["code", "crypto"],
        "rationale": "MD5 and SHA-1 are collision-prone and unsuitable for integrity or password hashing.",
        "remediation": "Use SHA-256 or better for integrity and bcrypt/argon2/scrypt for passwords.",
    },
    {
        "id": "CRY-002", "control_ref": "CODE-04", "severity": "low",
        "title": "Non-cryptographic randomness used",
        "pattern": r"\brandom\.(?:random|randint|choice|choices|randrange)\s*\(",
        "rulesets": ["code", "crypto"],
        "rationale": "The pseudo-random module is predictable; if used for tokens, identifiers or keys it is insecure.",
        "remediation": "Use the secrets module or a CSPRNG for security-sensitive values; keep random only for non-security use.",
    },
    {
        "id": "DES-001", "control_ref": "CODE-05", "severity": "high",
        "title": "Insecure deserialisation",
        "pattern": r"\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.load\s*\((?![^\n]{0,80}SafeLoader)|\.unserialize\s*\(",
        "rulesets": ["code", "deserialisation"],
        "rationale": "Deserialising untrusted data into live objects can lead to arbitrary code execution.",
        "remediation": "Use JSON with schema validation, safe YAML loaders, and never deserialise untrusted input into native objects.",
    },
    {
        "id": "ERR-001", "control_ref": "CODE-07", "severity": "medium",
        "title": "Debug mode enabled in code",
        "pattern": r"\bdebug\s*=\s*True\b",
        "rulesets": ["code", "errors"],
        "rationale": "Debug mode commonly exposes stack traces, internal paths and an interactive debugger.",
        "remediation": "Disable debug mode outside local development and gate diagnostic output behind an explicit opt-in.",
    },
    {
        "id": "ERR-002", "control_ref": "CODE-07", "severity": "low",
        "title": "Bare except swallows failures",
        "pattern": r"(?m)^\s*except\s*:",
        "rulesets": ["code", "errors"],
        "rationale": "A bare except catches everything (including interrupts) and hides failures instead of failing closed.",
        "remediation": "Catch specific exception types, log the failure without secrets, and fail closed on unexpected errors.",
    },
    {
        "id": "PAT-001", "control_ref": "CODE-09", "severity": "medium",
        "title": "User-controlled path reaches file operation",
        "pattern": r"(?:open|send_file|read_file|os\.remove)\s*\([^\n]{0,140}(?:request\.(?:args|form|GET|POST|query|params)|input\s*\()",
        "rulesets": ["code", "path"],
        "rationale": "Request-controlled input is used to build a filesystem path, enabling traversal or arbitrary file read/delete.",
        "remediation": "Canonicalise the path, reject absolute paths and symlinks, and verify it stays within an allow-listed root.",
    },
]

RULESET_MAP = {
    "secrets": ("secrets",),
    "injection": ("injection",),
    "crypto": ("crypto",),
    "auth": ("auth",),
    "deserialisation": ("deserialisation",),
    "errors": ("errors",),
    "path": ("path",),
    "deps": ("deps",),
    "code": ("code",),
    "all": ("code",),
}


def ruleset_names():
    return sorted(RULESET_MAP.keys())


def scan(text, ruleset="code"):
    """Run the deterministic ruleset over text. Returns redacted match records."""
    if not text:
        return []
    tags = RULESET_MAP.get((ruleset or "code").lower(), ("code",))
    hits = []
    for rule in RULES:
        if not any(t in rule["rulesets"] for t in tags):
            continue
        regex = re.compile(rule["pattern"], re.MULTILINE)
        for match in regex.finditer(text):
            start, end = match.span()
            line_no = text.count("\n", 0, start) + 1
            line_start = text.rfind("\n", 0, start) + 1
            line_end = text.find("\n", end)
            if line_end == -1:
                line_end = len(text)
            snippet = mask_snippet(text[line_start:line_end], 160)
            hits.append({
                "rule_id": rule["id"],
                "control_ref": rule["control_ref"],
                "severity": rule["severity"],
                "title": rule["title"],
                "match": snippet,
                "span": [start, end],
                "line": line_no,
                "rationale": rule["rationale"],
                "remediation": rule["remediation"],
            })
    hits.sort(key=lambda h: (h["span"][0], h["rule_id"]))
    return hits


def rule_by_id(rule_id):
    for rule in RULES:
        if rule["id"] == rule_id:
            return rule
    return None
