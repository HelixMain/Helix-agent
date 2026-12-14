#!/usr/bin/env python3
"""Tiny MCP server over stdio, used only by helix-agent's tests.

Speaks newline-delimited JSON-RPC 2.0 (MCP revision 2024-11-05) and
implements exactly initialize, tools/list and tools/call, plus the
notifications/initialized notification. It exists so the tool registry is
tested against a real child process and a real pipe, not a mock.
"""
import json
import sys

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {"name": "read_text", "description": "Return the text argument",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
    {"name": "boom", "description": "Always fails",
     "inputSchema": {"type": "object", "properties": {}}},
    # A tool the server deliberately lists without an inputSchema, so tool
    # health can prove "no-schema" is refused by name rather than guessed.
    {"name": "plain", "description": "No declared input schema"},
]


def reply(payload):
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main():
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            message = json.loads(raw)
        except ValueError:
            reply({"jsonrpc": "2.0", "id": None,
                   "error": {"code": -32700, "message": "parse error"}})
            continue
        method = message.get("method")
        req_id = message.get("id")
        params = message.get("params") or {}
        if req_id is None:  # notification
            continue
        if method == "initialize":
            reply({"jsonrpc": "2.0", "id": req_id, "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-mcp", "version": "0.0.1"},
            }})
        elif method == "tools/list":
            reply({"jsonrpc": "2.0", "id": req_id,
                   "result": {"tools": TOOLS}})
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "read_text":
                reply({"jsonrpc": "2.0", "id": req_id, "result": {
                    "content": [{"type": "text", "text": str(args.get("text", ""))}],
                    "isError": False}})
            else:
                reply({"jsonrpc": "2.0", "id": req_id, "result": {
                    "content": [{"type": "text", "text": "tool failed"}],
                    "isError": True}})
        else:
            reply({"jsonrpc": "2.0", "id": req_id,
                   "error": {"code": -32601, "message": "method not found"}})


if __name__ == "__main__":
    main()
