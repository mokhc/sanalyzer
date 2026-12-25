"""Secret custodian: volatile RAM custody, optional DPAPI wrap, VirtualLock, wipe, shred, total reset.

The API key lives only in a mutable bytearray that is pinned with VirtualLock where
available, zeroised in place on wipe, and never written to disk in plaintext.
"""
import ctypes
import hashlib
import os
import secrets
import sys

try:
    from .loopback_guard import GuardError  # noqa: F401  (kept for import parity)
except Exception:  # pragma: no cover
    GuardError = Exception


class SecretCustodian:
    """Holds the current reasoning backend choice and its secret material.

    mode/tier:
      "key"     tier 1 — hosted API key held in RAM
      "local"   tier 2 — local keyless OpenAI-compatible endpoint
      "offline" tier 3 — deterministic rule-based analyser (no secret)
    """

    def __init__(self, wrapped_key_path=None):
        self._buf = None            # bytearray holding UTF-8 key bytes
        self._locked = False
        self._provider = None
        self._mode = "offline"
        self._tier = 3
        self._local_endpoint = None
        self._local_model = None
        self._fingerprint = None
        self._wrapped_path = wrapped_key_path

    # -- state -----------------------------------------------------------
    @property
    def mode(self):
        return self._mode

    @property
    def tier(self):
        return self._tier

    @property
    def provider(self):
        return self._provider

    @property
    def local_endpoint(self):
        return self._local_endpoint

    @property
    def local_model(self):
        return self._local_model

    def key_held(self):
        return self._buf is not None

    def get_key(self):
        if self._buf is None:
            return None
        return bytes(self._buf).decode("utf-8", errors="replace")

    def fingerprint(self):
        """Non-reversible fingerprint of the held key (never the key itself)."""
        return self._fingerprint

    def status(self):
        return {
            "mode": self._mode,
            "tier": self._tier,
            "provider": self._provider,
            "key_held": self._buf is not None,
            "key_fingerprint": self._fingerprint,
            "ram_locked": self._locked,
            "local_endpoint": self._local_endpoint,
            "local_model": self._local_model,
        }

    # -- transitions -----------------------------------------------------
    def hold_key(self, provider, key):
        if not isinstance(key, str):
            raise ValueError("API key must be a string")
        key = key.strip()
        if not key:
            raise ValueError("API key is empty")
        if any(ch.isspace() for ch in key):
            raise ValueError("API key must not contain whitespace")
        if len(key) < 8 or len(key) > 512:
            raise ValueError("API key length looks invalid")
        self.wipe()
        buf = bytearray(key.encode("utf-8"))
        self._buf = buf
        self._try_lock(buf)
        self._provider = provider
        self._mode = "key"
        self._tier = 1
        self._local_endpoint = None
        self._local_model = None
        self._fingerprint = fingerprint(key)
        return self.status()

    def hold_local(self, endpoint, model=None):
        self.wipe()
        self._mode = "local"
        self._tier = 2
        self._provider = "local"
        self._local_endpoint = endpoint
        self._local_model = model
        self._fingerprint = None
        return self.status()

    def set_offline(self):
        self.wipe()
        self._mode = "offline"
        self._tier = 3
        self._provider = None
        self._local_endpoint = None
        self._local_model = None
        self._fingerprint = None
        return self.status()

    def wipe(self):
        """Zeroise the key buffer in place, unlock it, then release it."""
        if self._buf is not None:
            try:
                for i in range(len(self._buf)):
                    self._buf[i] = 0
            except Exception:
                pass
            self._try_unlock(self._buf)
            self._buf = None
        self._locked = False
        self._provider = None
        self._fingerprint = None
        if self._mode == "key":
            self._mode = "offline"
            self._tier = 3
        return self.status()

    def total_reset(self):
        """Wipe key material and shred any DPAPI-wrapped key file."""
        self.wipe()
        removed = False
        if self._wrapped_path and os.path.exists(self._wrapped_path):
            shred_file(self._wrapped_path)
            removed = True
        return {"ok": True, "wrapped_removed": removed, "status": self.set_offline()}

    # -- OS memory locking ----------------------------------------------
    def _try_lock(self, buf):
        if sys.platform != "win32" or not buf:
            return
        try:
            kernel32 = ctypes.windll.kernel32
            arr = (ctypes.c_char * len(buf)).from_buffer(buf)
            addr = ctypes.addressof(arr)
            self._locked = bool(kernel32.VirtualLock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf))))
        except Exception:
            self._locked = False

    def _try_unlock(self, buf):
        if sys.platform != "win32" or not buf:
            return
        try:
            kernel32 = ctypes.windll.kernel32
            arr = (ctypes.c_char * len(buf)).from_buffer(buf)
            addr = ctypes.addressof(arr)
            kernel32.VirtualUnlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf)))
        except Exception:
            pass

    # -- optional DPAPI-wrapped persistence -------------------------------
    def wrap_to_file(self, provider, key):
        """Persist the key DPAPI-wrapped (never plaintext). Off by default."""
        if sys.platform != "win32":
            raise RuntimeError("DPAPI persistence is only available on Windows")
        if not self._wrapped_path:
            raise RuntimeError("No wrapped-key path configured")
        blob = dpapi_protect(key.encode("utf-8"))
        os.makedirs(os.path.dirname(os.path.abspath(self._wrapped_path)), exist_ok=True)
        with open(self._wrapped_path, "wb") as fh:
            fh.write(provider.encode("utf-8") + b"\n" + blob)
            fh.flush()
            os.fsync(fh.fileno())
        return self._wrapped_path

    def unwrap_from_file(self):
        if not self._wrapped_path or not os.path.exists(self._wrapped_path):
            return None
        with open(self._wrapped_path, "rb") as fh:
            raw = fh.read()
        try:
            provider_raw, blob = raw.split(b"\n", 1)
            return provider_raw.decode("utf-8"), dpapi_unprotect(blob).decode("utf-8")
        except Exception:
            return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def fingerprint(key):
    """Non-reversible key fingerprint: sha256, truncated, never the key."""
    if not key:
        return None
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return "sha256:" + digest[:16]


def shred_file(path, passes=1):
    """Overwrite a file with random bytes, fsync, then unlink it (secure delete)."""
    if not os.path.isfile(path):
        return False
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            for _ in range(max(1, passes)):
                fh.seek(0)
                remaining = size
                while remaining > 0:
                    block = secrets.token_bytes(min(65536, remaining))
                    fh.write(block)
                    remaining -= len(block)
                fh.flush()
                os.fsync(fh.fileno())
        os.remove(path)
        return True
    except OSError:
        try:
            os.remove(path)
            return True
        except OSError:
            return False


def shred_tree(directory, keep=()):
    """Shred and remove every regular file under directory. Returns count."""
    count = 0
    if not os.path.isdir(directory):
        return 0
    keep_abs = {os.path.abspath(k) for k in keep}
    for base, _dirs, files in os.walk(directory):
        for name in files:
            full = os.path.abspath(os.path.join(base, name))
            if full in keep_abs:
                continue
            if shred_file(full):
                count += 1
    return count


# ---------------------------------------------------------------------------
# Windows DPAPI binding (ctypes, no third-party dependency)
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_void_p)]

    def dpapi_protect(data, entropy=None):
        """Encrypt bytes under the current Windows user's DPAPI key."""
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(data, len(data))
        blob_in = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.c_void_p))
        blob_out = _DATA_BLOB()
        ent_blob = None
        ent_ptr = None
        if entropy:
            ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
            ent_blob = _DATA_BLOB(len(entropy), ctypes.cast(ent_buf, ctypes.c_void_p))
            ent_ptr = ctypes.byref(ent_blob)
        ok = crypt32.CryptProtectData(
            ctypes.byref(blob_in), "SAnalyzer", ent_ptr, None, None, 0x01, ctypes.byref(blob_out)
        )
        if not ok:
            raise OSError("CryptProtectData failed")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)

    def dpapi_unprotect(blob, entropy=None):
        """Decrypt DPAPI-protected bytes."""
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(blob, len(blob))
        blob_in = _DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.c_void_p))
        blob_out = _DATA_BLOB()
        ent_blob = None
        ent_ptr = None
        if entropy:
            ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
            ent_blob = _DATA_BLOB(len(entropy), ctypes.cast(ent_buf, ctypes.c_void_p))
            ent_ptr = ctypes.byref(ent_blob)
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, ent_ptr, None, None, 0x01, ctypes.byref(blob_out)
        )
        if not ok:
            raise OSError("CryptUnprotectData failed")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)
else:  # pragma: no cover - non-Windows fallback keeps imports working
    def dpapi_protect(data, entropy=None):
        raise RuntimeError("DPAPI is only available on Windows")

    def dpapi_unprotect(blob, entropy=None):
        raise RuntimeError("DPAPI is only available on Windows")
