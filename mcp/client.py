"""Stdio MCP client used by the outer harness.

Spawns mcp/server.py as a subprocess and speaks newline-delimited JSON-RPC 2.0.
"""
import json
import os
import subprocess
import sys
import threading

try:
    import queue
except ImportError:  # pragma: no cover
    import Queue as queue


class MCPError(Exception):
    pass


class MCPToolError(MCPError):
    """A tool returned isError=true."""


class MCPTimeout(MCPError):
    pass


class MCPClient(object):
    def __init__(self, data_dir, checklists_dir=None, server_script=None, cwd=None):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.root = root
        self.server_script = server_script or os.path.join(root, "mcp", "server.py")
        self.data_dir = os.path.abspath(data_dir)
        self.checklists_dir = os.path.abspath(checklists_dir or os.path.join(root, "checklists"))
        cmd = [
            sys.executable or "python",
            self.server_script,
            "--data-dir", self.data_dir,
            "--checklists-dir", self.checklists_dir,
        ]
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd or root,
            bufsize=0,
            creationflags=creationflags,
        )
        self._next_id = 0
        self._id_lock = threading.Lock()
        self._responses = {}
        self._cond = threading.Condition()
        self._stderr_lines = []
        self._alive = True
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()
        self._err_reader = threading.Thread(target=self._read_stderr, daemon=True)
        self._err_reader.start()
        self._initialized = False

    # -- background readers ------------------------------------------------
    def _read_stdout(self):
        try:
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if isinstance(message, dict) and "id" in message:
                    with self._cond:
                        self._responses[message["id"]] = message
                        self._cond.notify_all()
        finally:
            with self._cond:
                self._alive = False
                self._cond.notify_all()

    def _read_stderr(self):
        try:
            while True:
                line = self.proc.stderr.readline()
                if not line:
                    break
                self._stderr_lines.append(line.decode("utf-8", errors="replace").rstrip())
                if len(self._stderr_lines) > 400:
                    del self._stderr_lines[:200]
        except Exception:
            pass

    # -- low-level protocol ------------------------------------------------
    def _write(self, message):
        if self.proc.poll() is not None:
            raise MCPError("MCP server is not running")
        data = (json.dumps(message, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MCPError("Could not write to MCP server: %s" % exc)

    def request(self, method, params=None, timeout=180):
        with self._id_lock:
            self._next_id += 1
            msg_id = self._next_id
        message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            message["params"] = params
        self._write(message)
        deadline_reached = threading.Event()
        with self._cond:
            while msg_id not in self._responses:
                if not self._alive:
                    raise MCPError("MCP server closed the connection")
                if not self._cond.wait(timeout=timeout):
                    raise MCPTimeout("MCP request timed out: %s" % method)
                if deadline_reached.is_set():
                    break
            response = self._responses.pop(msg_id, None)
        if response is None:
            raise MCPTimeout("MCP request timed out: %s" % method)
        if "error" in response:
            err = response["error"] or {}
            raise MCPError(err.get("message") or "MCP error")
        return response.get("result")

    def notify(self, method, params=None):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self._write(message)

    # -- MCP lifecycle -----------------------------------------------------
    def initialize(self):
        result = self.request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "sanalyzer-harness", "version": "1.0.0"},
        }, timeout=30)
        self.notify("notifications/initialized")
        self._initialized = True
        return result

    def ensure_started(self):
        if not self._initialized:
            self.initialize()

    def list_tools(self):
        self.ensure_started()
        result = self.request("tools/list", {}, timeout=30) or {}
        return result.get("tools") or []

    def call_tool(self, name, arguments=None, timeout=180):
        self.ensure_started()
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}}, timeout=timeout)
        if not isinstance(result, dict):
            raise MCPError("Malformed tools/call result")
        content = result.get("content") or []
        text = ""
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text += item.get("text", "")
        if result.get("isError"):
            raise MCPToolError(text or ("Tool failed: %s" % name))
        if not text:
            return {}
        try:
            return json.loads(text)
        except ValueError:
            return {"text": text}

    # -- SAnalyzer control methods ----------------------------------------
    def declare_root(self, root):
        self.ensure_started()
        return self.request("sa/declare_root", {"root": root}, timeout=30)

    def clear_roots(self):
        self.ensure_started()
        return self.request("sa/clear_roots", {}, timeout=30)

    def reset(self):
        self.ensure_started()
        return self.request("sa/reset", {}, timeout=30)

    def status(self):
        self.ensure_started()
        return self.request("sa/status", {}, timeout=30)

    def close(self):
        try:
            if self.proc and self.proc.poll() is None:
                try:
                    self.proc.stdin.close()
                except Exception:
                    pass
                try:
                    self.proc.wait(timeout=3)
                except Exception:
                    self.proc.terminate()
        except Exception:
            pass

    def stderr_tail(self, lines=20):
        return "\n".join(self._stderr_lines[-lines:])
