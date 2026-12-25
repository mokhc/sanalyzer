"""Provider adapters — normalise chat completions across vendors.

Chinese vendors are listed first, per project convention. All adapters use the
standard library only (urllib). The local adapter is keyless and targets an
OpenAI-compatible endpoint on loopback (Xinference / LMDeploy / Ollama).
"""
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request

from providers.base import (
    AuthError,
    BadResponse,
    BaseAdapter,
    ProviderError,
    ProviderTimeout,
    ProviderUnavailable,
    RateLimitError,
)

# Ordered registry used by the secret-gate dropdown (Chinese vendors first).
PROVIDERS = [
    {"key": "deepseek", "label": "DeepSeek", "style": "openai", "endpoint": "https://api.deepseek.com/v1", "model": "deepseek-chat", "vendor": "DeepSeek (深度求索)"},
    {"key": "glm", "label": "GLM (Zhipu)", "style": "openai", "endpoint": "https://open.bigmodel.cn/api/paas/v4", "model": "glm-4-flash", "vendor": "Zhipu (智谱)"},
    {"key": "kimi", "label": "Kimi (Moonshot)", "style": "openai", "endpoint": "https://api.moonshot.cn/v1", "model": "moonshot-v1-8k", "vendor": "Moonshot (月之暗面)"},
    {"key": "qwen", "label": "Qwen (DashScope)", "style": "openai", "endpoint": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": "qwen-plus", "vendor": "Alibaba (通义千问)"},
    {"key": "qianfan", "label": "Qianfan (Baidu)", "style": "openai", "endpoint": "https://qianfan.baidubce.com/v2", "model": "ernie-4.5-turbo-128k", "vendor": "Baidu (百度千帆)"},
    {"key": "minimax", "label": "MiniMax", "style": "openai", "endpoint": "https://api.minimax.chat/v1", "model": "MiniMax-Text-01", "vendor": "MiniMax (稀宇科技)"},
    {"key": "openai", "label": "OpenAI", "style": "openai", "endpoint": "https://api.openai.com/v1", "model": "gpt-4o-mini", "vendor": "OpenAI"},
    {"key": "anthropic", "label": "Anthropic", "style": "anthropic", "endpoint": "https://api.anthropic.com/v1", "model": "claude-3-5-sonnet-latest", "vendor": "Anthropic"},
    {"key": "gemini", "label": "Gemini", "style": "gemini", "endpoint": "https://generativelanguage.googleapis.com/v1beta", "model": "gemini-2.0-flash", "vendor": "Google"},
]

PROVIDER_MAP = {p["key"]: p for p in PROVIDERS}

USER_AGENT = "SAnalyzer/1.0 (local security review)"

# Candidate loopback endpoints for cascade level 2 (Xinference / LMDeploy / Ollama).
LOCAL_CANDIDATES = [
    "http://127.0.0.1:8000/v1",
    "http://127.0.0.1:8001/v1",
    "http://127.0.0.1:8080/v1",
    "http://127.0.0.1:11434/v1",
    "http://127.0.0.1:9997/v1",
    "http://127.0.0.1:30000/v1",
]


def provider_catalog():
    """Public metadata for the UI dropdown (never includes secrets)."""
    catalog = []
    for p in PROVIDERS:
        catalog.append({
            "key": p["key"],
            "label": p["label"],
            "endpoint": p["endpoint"],
            "model": _env_model(p["key"], p["model"]),
            "vendor": p["vendor"],
        })
    return catalog


def _env_model(provider_key, default):
    env_key = "SA_MODEL_" + provider_key.upper()
    return os.environ.get(env_key) or default


def _http_json(url, headers, payload, timeout):
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": USER_AGENT}
    req_headers.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(2048).decode("utf-8", errors="replace")
        except Exception:
            pass
        if exc.code in (401, 403):
            raise AuthError("Provider rejected the credential (HTTP %d)" % exc.code)
        if exc.code == 429:
            raise RateLimitError("Provider rate limit or quota exceeded (HTTP 429)")
        if exc.code >= 500:
            raise ProviderUnavailable("Provider server error (HTTP %d)" % exc.code)
        raise BadResponse("Provider returned HTTP %d: %s" % (exc.code, body[:300]))
    except socket.timeout:
        raise ProviderTimeout("Provider request timed out after %ss" % timeout)
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, socket.timeout):
            raise ProviderTimeout("Provider request timed out after %ss" % timeout)
        raise ProviderUnavailable("Provider endpoint unreachable: %s" % (reason,))
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        raise BadResponse("Provider returned a non-JSON response")


class OpenAICompatAdapter(BaseAdapter):
    """Chat Completions adapter shared by DeepSeek / GLM / Kimi / Qwen / Qianfan / MiniMax / OpenAI / local."""

    def __init__(self, name, label, key=None, model=None, endpoint=None, timeout=90, tier=1):
        super(OpenAICompatAdapter, self).__init__(key=key, model=model, endpoint=endpoint, timeout=timeout)
        self.name = name
        self.label = label
        self.tier = tier

    def chat(self, messages, max_tokens=4096, temperature=0.2):
        base = (self.endpoint or "").rstrip("/")
        if not base:
            raise ProviderUnavailable("No endpoint configured for %s" % self.label)
        url = base + "/chat/completions"
        headers = {}
        if self.key:
            headers["Authorization"] = "Bearer " + self.key
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        data = _http_json(url, headers, payload, self.timeout)
        try:
            choices = data.get("choices") or []
            message = choices[0].get("message") or {}
            content = message.get("content")
            if isinstance(content, list):
                # Some gateways return content as a list of parts.
                content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
            if not content:
                raise BadResponse("Provider response contained no content")
            return content
        except (IndexError, AttributeError, TypeError, KeyError):
            raise BadResponse("Unexpected provider response shape")


class AnthropicAdapter(BaseAdapter):
    def __init__(self, key=None, model=None, endpoint=None, timeout=90):
        super(AnthropicAdapter, self).__init__(key=key, model=model, endpoint=endpoint, timeout=timeout)
        self.name = "anthropic"
        self.label = "Anthropic"
        self.tier = 1

    def chat(self, messages, max_tokens=4096, temperature=0.2):
        base = (self.endpoint or "https://api.anthropic.com/v1").rstrip("/")
        url = base + "/messages"
        system_parts = []
        chat_messages = []
        for msg in messages:
            role = msg.get("role")
            content = msg.get("content", "")
            if role == "system":
                system_parts.append(content)
            else:
                chat_messages.append({"role": "user" if role != "assistant" else "assistant", "content": content})
        headers = {
            "x-api-key": self.key or "",
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": chat_messages,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        data = _http_json(url, headers, payload, self.timeout)
        try:
            blocks = data.get("content") or []
            text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
            if not text:
                raise BadResponse("Anthropic response contained no text block")
            return text
        except (AttributeError, TypeError):
            raise BadResponse("Unexpected Anthropic response shape")


class GeminiAdapter(BaseAdapter):
    def __init__(self, key=None, model=None, endpoint=None, timeout=90):
        super(GeminiAdapter, self).__init__(key=key, model=model, endpoint=endpoint, timeout=timeout)
        self.name = "gemini"
        self.label = "Gemini"
        self.tier = 1

    def chat(self, messages, max_tokens=4096, temperature=0.2):
        base = (self.endpoint or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        model = self.model or "gemini-2.0-flash"
        url = "%s/models/%s:generateContent?key=%s" % (base, urllib.parse.quote(model), urllib.parse.quote(self.key or ""))
        system_parts = []
        contents = []
        for msg in messages:
            role = msg.get("role")
            content = msg.get("content", "")
            if role == "system":
                system_parts.append(content)
            else:
                contents.append({
                    "role": "user" if role != "assistant" else "model",
                    "parts": [{"text": content}],
                })
        payload = {
            "contents": contents,
            "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
        }
        if system_parts:
            payload["system_instruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        data = _http_json(url, {"Content-Type": "application/json"}, payload, self.timeout)
        try:
            candidates = data.get("candidates") or []
            parts = candidates[0].get("content", {}).get("parts", [])
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
            if not text:
                raise BadResponse("Gemini response contained no text")
            return text
        except (IndexError, AttributeError, TypeError):
            raise BadResponse("Unexpected Gemini response shape")


class LocalAdapter(OpenAICompatAdapter):
    """Cascade level 2: keyless OpenAI-compatible endpoint on loopback."""

    def __init__(self, endpoint, model=None, timeout=120):
        resolved_model = model or os.environ.get("SA_MODEL_LOCAL") or "local-model"
        super(LocalAdapter, self).__init__(
            name="local", label="Local endpoint", key=None, model=resolved_model,
            endpoint=endpoint, timeout=timeout, tier=2,
        )

    def chat(self, messages, max_tokens=4096, temperature=0.2):
        if not self.model or self.model == "local-model":
            discovered = discover_local_model(self.endpoint)
            if discovered:
                self.model = discovered
        return super(LocalAdapter, self).chat(messages, max_tokens=max_tokens, temperature=temperature)


class MockAdapter(BaseAdapter):
    """Deterministic test adapter (never used unless explicitly selected)."""

    name = "mock"
    label = "Mock (test only)"
    tier = 1

    def __init__(self, model=None, endpoint=None):
        super(MockAdapter, self).__init__(key="mock", model=model or "mock", endpoint=endpoint)

    def chat(self, messages, max_tokens=4096, temperature=0.2):
        prompt = "\n".join(m.get("content", "") for m in messages)
        import re
        ev_ids = []
        for ev in re.findall(r"\[(EV-\d{4,})\]", prompt):
            if ev not in ev_ids:
                ev_ids.append(ev)
        refs = re.findall(r'"control_ref"\s*:\s*"([A-Z]+-\d+)"', prompt)
        seen = []
        for ref in refs:
            if ref not in seen:
                seen.append(ref)
        findings = []
        for idx, ref in enumerate(seen[:4]):
            findings.append({
                "control_ref": ref,
                "title": "Mock review note for %s" % ref,
                "severity": ["high", "medium", "low"][idx % 3],
                "confidence": "medium",
                "evidence": ev_ids[:2] if ev_ids else [],
                "rationale": "Mock adapter finding for %s grounded in the supplied excerpts." % ref,
                "remediation": "Mock remediation for %s." % ref,
            })
        return json.dumps(findings)


def get_adapter(provider, key=None, model=None, endpoint=None, timeout=90):
    """Build an adapter for a provider key, or LocalAdapter for 'local'."""
    provider_key = (provider or "").strip().lower()
    if provider_key == "local":
        if not endpoint:
            raise ProviderUnavailable("No local endpoint configured")
        return LocalAdapter(endpoint=endpoint, model=model, timeout=timeout)
    if provider_key == "mock":
        return MockAdapter()
    meta = PROVIDER_MAP.get(provider_key)
    if not meta:
        raise ValueError("Unknown provider: %s" % provider)
    resolved_model = model or _env_model(provider_key, meta["model"])
    resolved_endpoint = endpoint or meta["endpoint"]
    if meta["style"] == "anthropic":
        return AnthropicAdapter(key=key, model=resolved_model, endpoint=resolved_endpoint, timeout=timeout)
    if meta["style"] == "gemini":
        return GeminiAdapter(key=key, model=resolved_model, endpoint=resolved_endpoint, timeout=timeout)
    return OpenAICompatAdapter(
        name=provider_key, label=meta["label"], key=key, model=resolved_model,
        endpoint=resolved_endpoint, timeout=timeout,
    )


# ---------------------------------------------------------------------------
# Local endpoint probing (cascade level 2)
# ---------------------------------------------------------------------------

def _get_json(url, timeout):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def discover_local_model(endpoint, timeout=2.0):
    try:
        data = _get_json(endpoint.rstrip("/") + "/models", timeout)
    except Exception:
        return None
    models = data.get("data") if isinstance(data, dict) else None
    if isinstance(models, list) and models:
        first = models[0]
        if isinstance(first, dict) and first.get("id"):
            return first["id"]
    return None


def probe_local_endpoint(preferred=None, timeout=1.5):
    """Return (endpoint, model) for the first reachable local endpoint, or (None, None)."""
    candidates = []
    if preferred:
        candidates.append(preferred.rstrip("/"))
    env_ep = os.environ.get("SA_LOCAL_ENDPOINT")
    if env_ep:
        candidates.append(env_ep.rstrip("/"))
    candidates.extend(LOCAL_CANDIDATES)
    seen = set()
    for base in candidates:
        if base in seen:
            continue
        seen.add(base)
        try:
            data = _get_json(base + "/models", timeout)
        except Exception:
            continue
        model = None
        models = data.get("data") if isinstance(data, dict) else None
        if isinstance(models, list) and models and isinstance(models[0], dict):
            model = models[0].get("id")
        return base, model or "local-model"
    return None, None
