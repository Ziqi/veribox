# SPDX-License-Identifier: Apache-2.0
"""Google ADK (google/adk-python) tool callback adapter for veribox."""

from __future__ import annotations

import itertools
import time
from typing import Any, Mapping, Optional, Union

from ..core import Recorder, SinkClient, canonical_sha256


class VeriboxADKCallbacks:
    """Duck-types LlmAgent tool hooks without importing google.adk at runtime."""

    def __init__(
        self,
        *,
        recorder: Optional[Recorder] = None,
        sink_client: Optional[SinkClient] = None,
        session_id: Optional[str] = None,
        server_name: str = "google-adk",
        policy_id: str = "google-adk:default",
        mcp_protocol_version: str = "2026-07-28",
        include_arguments: bool = False,
    ) -> None:
        if (recorder is None) == (sink_client is None):
            raise ValueError("provide exactly one of recorder or sink_client")
        if sink_client is not None and not session_id:
            raise ValueError("session_id is required when using sink_client")
        self._recorder = recorder
        self._sink_client = sink_client
        if session_id:
            self._session_id = session_id
        else:
            assert recorder is not None
            self._session_id = recorder.session_id
        self._server_name = server_name
        self._policy_id = policy_id
        self._mcp_protocol_version = mcp_protocol_version
        self._include_arguments = include_arguments
        self._counter = itertools.count(1)
        self._inflight_started: dict[str, float] = {}

    def _extract_tool_name(self, tool: Any) -> str:
        name = getattr(tool, "name", None)
        if isinstance(name, str) and name:
            return name
        return str(tool)

    def _extract_call_id(self, tool_context: Any) -> str:
        for attr in ("function_call_id", "invocation_id", "call_id"):
            val = getattr(tool_context, attr, None)
            if isinstance(val, str) and val:
                return val
        return f"adk-call-{next(self._counter)}"

    def _normalize_json(self, value: Any) -> Any:
        if value is None or isinstance(value, (bool, int, float, str)):
            return value
        if isinstance(value, Mapping):
            return {str(k): self._normalize_json(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._normalize_json(v) for v in value]
        if hasattr(value, "model_dump") and callable(value.model_dump):
            return self._normalize_json(value.model_dump())
        return repr(value)

    def _emit(
        self,
        *,
        tool_name: str,
        call_id: str,
        args: Any,
        result: Any,
        is_error: bool,
        decision: str,
        latency_ms: Optional[int],
    ) -> dict[str, Any]:
        norm_args = self._normalize_json(args)
        norm_result = self._normalize_json(result)
        body: dict[str, Any] = {
            "mcp_protocol_version": self._mcp_protocol_version,
            "server_name": self._server_name,
            "tool_name": tool_name,
            "call_id": call_id,
            "arguments_sha256": canonical_sha256(norm_args),
            "result_sha256": canonical_sha256(norm_result),
            "decision": decision,
            "policy_id": self._policy_id,
            "is_error": is_error,
        }
        if latency_ms is not None:
            body["latency_ms"] = latency_ms
        if self._include_arguments:
            body["arguments"] = norm_args

        if self._sink_client is not None:
            return self._sink_client.submit(self._session_id, "mcp.tool_call.v1", body)
        assert self._recorder is not None
        return self._recorder.append("mcp.tool_call.v1", body)

    def before_tool_callback(
        self,
        tool: Any,
        args: Mapping[str, Any],
        tool_context: Any,
    ) -> Optional[dict[str, Any]]:
        call_id = self._extract_call_id(tool_context)
        self._inflight_started[call_id] = time.monotonic()
        return None

    def after_tool_callback(
        self,
        tool: Any,
        args: Mapping[str, Any],
        tool_context: Any,
        tool_response: Any,
    ) -> Optional[dict[str, Any]]:
        call_id = self._extract_call_id(tool_context)
        started = self._inflight_started.pop(call_id, None)
        latency_ms = int((time.monotonic() - started) * 1000) if started is not None else None
        self._emit(
            tool_name=self._extract_tool_name(tool),
            call_id=call_id,
            args=args,
            result=tool_response,
            is_error=False,
            decision="allow",
            latency_ms=latency_ms,
        )
        return None

    def on_tool_error_callback(
        self,
        tool: Any,
        args: Mapping[str, Any],
        tool_context: Any,
        error: Union[BaseException, str],
    ) -> Optional[dict[str, Any]]:
        call_id = self._extract_call_id(tool_context)
        started = self._inflight_started.pop(call_id, None)
        latency_ms = int((time.monotonic() - started) * 1000) if started is not None else None
        err_payload = {
            "error_type": type(error).__name__ if isinstance(error, BaseException) else "Error",
            "message": str(error),
        }
        self._emit(
            tool_name=self._extract_tool_name(tool),
            call_id=call_id,
            args=args,
            result=err_payload,
            is_error=True,
            decision="allow",
            latency_ms=latency_ms,
        )
        return None
