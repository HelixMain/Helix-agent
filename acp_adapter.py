"""ACP (Agent Client Protocol) stdio adapter for helix-agent.

Implements Agent Client Protocol v1 (protocolVersion 1) over stdio:
newline-delimited JSON-RPC 2.0 messages, per the official spec docs
(agentclientprotocol/agent-client-protocol, docs/protocol/v1:
initialization, session-setup, prompt-turn, cancellation, errors,
transports). Implemented directly against that spec with the standard
library only (the Python SDK `agent-client-protocol` 1.1.0 exists on
PyPI but is not required to speak the wire protocol).

Run (from any working directory; env per docs/runtime-contract.md):
    <venv-python> acp_adapter.py
All diagnostics go to stderr/the helix-agent log file; stdout carries
protocol messages only. See docs/acp-openbot.md for the full contract.
"""
import asyncio
import json
import secrets
import sys
import threading

import agent
import helix_runtime as runtime

PROTOCOL_VERSION = 1
AGENT_NAME = "helix-agent"
AGENT_TITLE = "Helix Agent"
AGENT_VERSION = "0.1.0"

# JSON-RPC / ACP error codes (spec: protocol/v1/error.mdx)
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
AUTH_REQUIRED = -32000
RESOURCE_NOT_FOUND = -32002


def _identity_ok() -> bool:
    """Fail-closed identity gate, consistent with docs/runtime-contract.md."""
    try:
        agent._require_keys()
    except Exception:
        return False
    return len(agent.SK_BYTES) == 32 and len(agent.PUB_BYTES) == 32


class AcpSession:
    def __init__(self, session_id: str, cwd: str):
        self.id = session_id
        self.cwd = cwd
        self.cancelled = asyncio.Event()
        self.lock = asyncio.Lock()
        self.steps_used = 0


class AcpServer:
    def __init__(self, llm_caller=None):
        self.llm_caller = llm_caller or agent.call_llm
        self.initialized = False
        self.sessions = {}
        self.prompt_tasks = {}
        self._task_session = {}
        self._write_lock = asyncio.Lock()

    # -- transport ------------------------------------------------------
    async def _send(self, payload: dict) -> None:
        line = json.dumps(payload, separators=(",", ":")).encode() + b"\n"
        async with self._write_lock:
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()

    async def _respond(self, req_id, result) -> None:
        await self._send({"jsonrpc": "2.0", "id": req_id, "result": result})

    async def _respond_error(self, req_id, code, message, data=None) -> None:
        error = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        await self._send({"jsonrpc": "2.0", "id": req_id, "error": error})

    async def _notify(self, method, params) -> None:
        await self._send({"jsonrpc": "2.0", "method": method, "params": params})

    # -- method handlers --------------------------------------------------
    async def _handle_initialize(self, req_id, params):
        if not isinstance(params, dict) or not isinstance(params.get("protocolVersion"), int):
            await self._respond_error(req_id, INVALID_PARAMS, "Invalid params: protocolVersion required")
            return
        if not _identity_ok():
            await self._respond_error(req_id, AUTH_REQUIRED, "Authentication required: helix-agent identity not configured")
            return
        self.initialized = True
        # Spec: respond with the requested version if supported, else the
        # latest supported version (1); the client decides whether to proceed.
        await self._respond(req_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "agentCapabilities": {
                "loadSession": False,
                "promptCapabilities": {"image": False, "audio": False, "embeddedContext": False},
                "mcpCapabilities": {"http": False, "sse": False},
            },
            "agentInfo": {"name": AGENT_NAME, "title": AGENT_TITLE, "version": AGENT_VERSION},
            "authMethods": [],
        })

    async def _handle_session_new(self, req_id, params):
        if not _identity_ok():
            await self._respond_error(req_id, AUTH_REQUIRED, "Authentication required: helix-agent identity not configured")
            return
        if not isinstance(params, dict) or not isinstance(params.get("cwd"), str):
            await self._respond_error(req_id, INVALID_PARAMS, "Invalid params: cwd (string) required")
            return
        mcp_servers = params.get("mcpServers", [])
        if not isinstance(mcp_servers, list):
            await self._respond_error(req_id, INVALID_PARAMS, "Invalid params: mcpServers must be a list")
            return
        if mcp_servers:
            await self._respond_error(req_id, INVALID_PARAMS, "Invalid params: MCP servers not supported by this agent")
            return
        session_id = "sess_" + secrets.token_hex(8)
        self.sessions[session_id] = AcpSession(session_id, params["cwd"])
        await self._respond(req_id, {"sessionId": session_id})

    def _extract_prompt_text(self, params):
        """Return (text, None) or (None, error_message). Spec content.mdx shapes."""
        if not isinstance(params, dict):
            return None, "Invalid params: params object required"
        prompt = params.get("prompt")
        if not isinstance(prompt, list) or not prompt:
            return None, "Invalid params: prompt (non-empty list) required"
        parts = []
        for block in prompt:
            if not isinstance(block, dict):
                return None, "Invalid params: prompt blocks must be objects"
            btype = block.get("type")
            if btype == "text" and isinstance(block.get("text"), str):
                parts.append(block["text"])
            elif btype == "resource_link" and isinstance(block.get("uri"), str):
                parts.append(block["uri"])
            else:
                return None, "Invalid params: unsupported prompt content block"
        text = "\n".join(p for p in parts if p).strip()
        if not text:
            return None, "Invalid params: prompt contains no text"
        return text, None

    async def _handle_session_prompt(self, req_id, params):
        if not _identity_ok():
            await self._respond_error(req_id, AUTH_REQUIRED, "Authentication required: helix-agent identity not configured")
            return
        if not isinstance(params, dict):
            await self._respond_error(req_id, INVALID_PARAMS, "Invalid params: params object required")
            return
        session_id = params.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            await self._respond_error(req_id, INVALID_PARAMS, "Invalid params: sessionId (string) required")
            return
        session = self.sessions.get(session_id)
        if session is None:
            await self._respond_error(req_id, RESOURCE_NOT_FOUND, "Resource not found", {"sessionId": session_id})
            return
        text, err = self._extract_prompt_text(params)
        if err:
            await self._respond_error(req_id, INVALID_PARAMS, err)
            return
        # Clear synchronously at dispatch: a session/cancel for this prompt
        # can only be processed after this point in the read loop, so a
        # cancel arriving while the turn waits on the session lock is kept.
        session.cancelled.clear()
        task = asyncio.create_task(self._run_prompt(session, req_id, text))
        self.prompt_tasks[req_id] = task
        self._task_session[id(task)] = session.id

    def _handle_session_cancel(self, params):
        if isinstance(params, dict):
            session = self.sessions.get(params.get("sessionId") or "")
            if session is not None:
                session.cancelled.set()

    def _handle_cancel_request(self, params):
        if isinstance(params, dict):
            task = self.prompt_tasks.get(params.get("requestId"))
            if task is not None:
                # Mark the owning session cancelled via task->session map below.
                for session in self.sessions.values():
                    if session.id == self._task_session.get(id(task)):
                        session.cancelled.set()

    # -- dispatch ---------------------------------------------------------
    async def dispatch(self, msg):
        if not isinstance(msg, dict):
            return
        method = msg.get("method")
        if not isinstance(method, str):
            return  # a response to a request we never sent; ignore
        req_id = msg.get("id")
        is_request = "id" in msg
        params = msg.get("params")

        if method == "session/cancel":
            self._handle_session_cancel(params)
            return
        if method == "$/cancel_request":
            self._handle_cancel_request(params)
            return
        if not is_request:
            return  # unknown notification: JSON-RPC says no response

        if method == "initialize":
            await self._handle_initialize(req_id, params)
            return
        if not self.initialized:
            await self._respond_error(req_id, INVALID_REQUEST, "Invalid request: not initialized")
            return
        if method == "session/new":
            await self._handle_session_new(req_id, params)
        elif method == "session/prompt":
            await self._handle_session_prompt(req_id, params)
        else:
            # Not advertised/implemented: session/load (loadSession=false),
            # session/resume|list|delete|set_*, authenticate, auth/*, logout,
            # fs/*, terminal/*, and any unknown method.
            await self._respond_error(req_id, METHOD_NOT_FOUND, "Method not found")

    async def _cap_stop(self, session: AcpSession, req_id, text: str) -> None:
        """Surface a cap stop as ordinary agent text, then stop the turn."""
        await self._notify("session/update", {
            "sessionId": session.id,
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "msg_" + secrets.token_hex(4),
                "content": {"type": "text", "text": text},
            },
        })
        await self._respond(req_id, {"stopReason": "refusal"})

    async def _run_prompt(self, session: AcpSession, req_id, text: str) -> None:
        try:
            async with session.lock:
                # ACP prompts ride the agent's own conversation slot in the
                # card memory namespace (mem/card/<card_id>/...): persisted
                # via the same get_context/store_turn path as text DMs, but
                # keyed by the agent pubkey, so ACP history stays separate
                # from any DM sender's history.
                sender = agent.PUB_HEX
                # Execution limits (Wave 1): the session is the task; steps
                # accumulate across its prompts and the receipt records how
                # every prompt stopped.
                budget = runtime.TaskBudget(
                    runtime.short_id(session.id),
                    "acp",
                    conversation=agent.conversation_slug(sender),
                    steps_used=session.steps_used,
                )
                try:
                    budget.step("model")
                    session.steps_used = budget.steps_used
                    messages = agent.get_context(sender) + [{"role": "user", "content": text}]
                    reply = await asyncio.wait_for(
                        self.llm_caller(messages), timeout=budget.remaining())
                except asyncio.TimeoutError:
                    budget.finish("time_cap", "model call exceeded task time limit")
                    await self._cap_stop(session, req_id, agent.cap_reply("time", budget))
                    return
                except runtime.CapExceeded as exc:
                    budget.finish_from_error(exc)
                    await self._cap_stop(session, req_id, agent.cap_reply(exc.cap, budget))
                    return
                except Exception:
                    budget.finish("error", "llm caller failed")
                    if session.cancelled.is_set():
                        await self._respond(req_id, {"stopReason": "cancelled"})
                    else:
                        await self._respond_error(req_id, INTERNAL_ERROR, "Internal error")
                    return
                if session.cancelled.is_set():
                    budget.finish("cancelled", "client cancelled")
                    await self._respond(req_id, {"stopReason": "cancelled"})
                    return
                agent.store_turn(sender, "user", text)
                agent.store_turn(sender, "assistant", reply)
                budget.finish("completed", "prompt")
                await self._notify("session/update", {
                    "sessionId": session.id,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg_" + secrets.token_hex(4),
                        "content": {"type": "text", "text": reply},
                    },
                })
                await self._respond(req_id, {"stopReason": "end_turn"})
        except asyncio.CancelledError:
            raise
        except Exception:
            await self._respond_error(req_id, INTERNAL_ERROR, "Internal error")
        finally:
            self.prompt_tasks.pop(req_id, None)
            self._task_session.pop(id(asyncio.current_task()), None)


def _stdin_reader(loop, queue):
    try:
        for raw in sys.stdin.buffer:
            loop.call_soon_threadsafe(queue.put_nowait, raw)
    except Exception:
        pass
    loop.call_soon_threadsafe(queue.put_nowait, None)


async def amain(llm_caller=None) -> int:
    server = AcpServer(llm_caller=llm_caller)
    loop = asyncio.get_running_loop()
    queue = asyncio.Queue()
    threading.Thread(target=_stdin_reader, args=(loop, queue), daemon=True).start()
    try:
        while True:
            raw = await queue.get()
            if raw is None:
                break
            if not raw.strip():
                continue
            try:
                msg = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                await server._respond_error(None, PARSE_ERROR, "Parse error")
                continue
            await server.dispatch(msg)
    finally:
        for task in list(server.prompt_tasks.values()):
            task.cancel()
        if server.prompt_tasks:
            await asyncio.gather(*list(server.prompt_tasks.values()), return_exceptions=True)
    return 0


def main() -> None:
    code = asyncio.run(amain())
    raise SystemExit(code)


if __name__ == "__main__":
    main()
