"""Append-only, hash-chained audit log (JSONL under ./data/audit.jsonl).

Each record embeds the SHA-256 of the previous record, forming a chain that the
UI can verify on demand. Secret material is never logged.
"""
import hashlib
import json
import os
import threading
from datetime import datetime, timezone

GENESIS = "sha256:" + "0" * 64


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_record(record):
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path):
        self.path = path
        self._lock = threading.RLock()
        self._seq = 0
        self._last_hash = GENESIS
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._load_tail()

    def _load_tail(self):
        if not os.path.isfile(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    seq = int(rec.get("seq", 0))
                    if seq >= self._seq:
                        self._seq = seq
                        self._last_hash = rec.get("hash", GENESIS)
        except Exception:
            # A corrupt tail is detected by verify(); keep a safe starting point.
            pass

    def append(self, stage, actor, action, detail=None, outcome="ok"):
        with self._lock:
            self._seq += 1
            record = {
                "seq": self._seq,
                "at": utc_now(),
                "stage": stage,
                "actor": actor,
                "action": action,
                "detail": detail or {},
                "outcome": outcome,
                "prev_hash": self._last_hash,
            }
            record["hash"] = _hash_record(record)
            line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._last_hash = record["hash"]
            return record

    def records(self, stage=None, since=None):
        result = []
        with self._lock:
            if not os.path.isfile(self.path):
                return result
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        result.append({"seq": None, "corrupt": True, "raw": line[:200]})
                        continue
                    if stage and stage != "all" and rec.get("stage") != stage:
                        continue
                    if since is not None:
                        try:
                            if int(rec.get("seq", 0)) <= int(since):
                                continue
                        except (TypeError, ValueError):
                            pass
                    result.append(rec)
        return result

    def verify(self):
        """Recompute the hash chain. Returns {ok, records, broken_at}."""
        prev = GENESIS
        count = 0
        with self._lock:
            if not os.path.isfile(self.path):
                return {"ok": True, "records": 0, "broken_at": None}
            with open(self.path, "r", encoding="utf-8") as fh:
                for idx, line in enumerate(fh, start=1):
                    line = line.strip()
                    if not line:
                        continue
                    count += 1
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        return {"ok": False, "records": count, "broken_at": rec_seq(None, idx)}
                    if rec.get("prev_hash") != prev:
                        return {"ok": False, "records": count, "broken_at": rec.get("seq", idx)}
                    if rec.get("hash") != _hash_record(rec):
                        return {"ok": False, "records": count, "broken_at": rec.get("seq", idx)}
                    prev = rec.get("hash")
        return {"ok": True, "records": count, "broken_at": None}

    def reset(self, actor="operator", action="total_reset"):
        """Clear the log, then record the reset event as the final (first) entry."""
        with self._lock:
            try:
                with open(self.path, "w", encoding="utf-8") as fh:
                    fh.write("")
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError:
                pass
            self._seq = 0
            self._last_hash = GENESIS
        return self.append("session", actor, action, {"note": "audit log cleared by total reset"}, "ok")


def rec_seq(rec, fallback):
    if isinstance(rec, dict):
        return rec.get("seq", fallback)
    return fallback
