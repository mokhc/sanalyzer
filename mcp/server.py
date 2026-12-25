#!/usr/bin/env python3
"""SAnalyzer MCP tool server (stdio JSON-RPC 2.0, newline-delimited).

Implements the Model Context Protocol surface used by the harness:
  initialize, notifications/initialized, ping, tools/list, tools/call
plus SAnalyzer control methods for declaring read roots and resetting state:
  sa/declare_root, sa/clear_roots, sa/reset, sa/status

stdout carries JSON-RPC only; diagnostics go to stderr.
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from mcp.tools import TOOL_HANDLERS, TOOL_SPECS, ToolContext, ToolError  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "sanalyzer-mcp", "version": "1.0.0"}


def log(message):
    try:
        sys.stderr.write("[mcp] %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


def write_message(obj):
    line = json.dumps(obj, ensure_ascii=True, separators=(",", ":")) + "\n"
    sys.stdout.buffer.write(line.encode("utf-8"))
    sys.stdout.buffer.flush()


def error_response(msg_id, code, message):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def result_response(msg_id, result):
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


class Server(object):
    def __init__(self, ctx):
        self.ctx = ctx

    def handle(self, message):
        """Return a response dict, or None for notifications."""
        if not isinstance(message, dict):
            return error_response(None, -32600, "Invalid Request")
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}
        is_notification = "id" not in message

        if not method:
            return None if is_notification else error_response(msg_id, -32600, "Invalid Request")

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            }
            return None if is_notification else result_response(msg_id, result)
        if method == "ping":
            return None if is_notification else result_response(msg_id, {})
        if method == "tools/list":
            return None if is_notification else result_response(msg_id, {"tools": TOOL_SPECS})
        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                arguments = {}
            handler = TOOL_HANDLERS.get(name)
            if not handler:
                result = {
                    "content": [{"type": "text", "text": "Unknown tool: %s" % name}],
                    "isError": True,
                }
                return None if is_notification else result_response(msg_id, result)
            try:
                output = handler(self.ctx, arguments)
                text = json.dumps(output, ensure_ascii=True)
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            except ToolError as exc:
                result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
            except Exception as exc:  # pragma: no cover - defensive
                log("tool %s crashed: %r" % (name, exc))
                result = {"content": [{"type": "text", "text": "Internal tool error: %s" % exc}], "isError": True}
            return None if is_notification else result_response(msg_id, result)
        if method == "sa/declare_root":
            try:
                real = self.ctx.add_root(params.get("root"))
                return None if is_notification else result_response(msg_id, {"ok": True, "root": real})
            except ToolError as exc:
                return None if is_notification else error_response(msg_id, -32602, str(exc))
        if method == "sa/clear_roots":
            self.ctx.clear_roots()
            return None if is_notification else result_response(msg_id, {"ok": True})
        if method == "sa/reset":
            return None if is_notification else result_response(msg_id, self.ctx.reset())
        if method == "sa/status":
            status = {
                "evidence_count": len(self.ctx.evidence),
                "roots": list(self.ctx.declared_roots),
                "data_dir": self.ctx.data_dir,
            }
            return None if is_notification else result_response(msg_id, status)

        if is_notification:
            return None
        return error_response(msg_id, -32601, "Method not found: %s" % method)


def main():
    parser = argparse.ArgumentParser(description="SAnalyzer MCP tool server (stdio)")
    parser.add_argument("--data-dir", default=os.path.join(ROOT, "data"))
    parser.add_argument("--checklists-dir", default=os.path.join(ROOT, "checklists"))
    args = parser.parse_args()

    ctx = ToolContext(args.data_dir, args.checklists_dir)
    server = Server(ctx)
    log("started; data_dir=%s" % ctx.data_dir)

    while True:
        try:
            raw = sys.stdin.buffer.readline()
        except KeyboardInterrupt:
            break
        if not raw:
            break
        raw = raw.strip()
        if not raw:
            continue
        try:
            message = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            write_message(error_response(None, -32700, "Parse error"))
            continue
        if isinstance(message, list):
            # Batch request (allowed by JSON-RPC)
            responses = []
            for item in message:
                resp = server.handle(item)
                if resp is not None:
                    responses.append(resp)
            if responses:
                write_message(responses)
            continue
        try:
            response = server.handle(message)
        except Exception as exc:  # pragma: no cover - defensive
            log("handler crashed: %r" % exc)
            msg_id = message.get("id") if isinstance(message, dict) else None
            response = error_response(msg_id, -32603, "Internal error: %s" % exc)
        if response is not None:
            write_message(response)
    log("stdin closed; exiting")


if __name__ == "__main__":
    main()
