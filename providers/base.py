"""Provider adapter interface and shared error taxonomy."""


class ProviderError(Exception):
    """Base class for adapter failures."""


class AuthError(ProviderError):
    """Key invalid / unauthorised (HTTP 401 or 403)."""


class RateLimitError(ProviderError):
    """Rate limit or quota exceeded (HTTP 429)."""


class ProviderTimeout(ProviderError):
    """Adapter deadline exceeded."""


class ProviderUnavailable(ProviderError):
    """Endpoint unreachable or 5xx."""


class BadResponse(ProviderError):
    """Malformed or unexpected response from the provider."""


class BaseAdapter(object):
    name = "base"
    label = "Base"
    tier = 1

    def __init__(self, key=None, model=None, endpoint=None, timeout=90):
        self.key = key
        self.model = model
        self.endpoint = endpoint
        self.timeout = timeout

    def chat(self, messages, max_tokens=4096, temperature=0.2):
        """Return the assistant text for a list of {role, content} messages."""
        raise NotImplementedError
