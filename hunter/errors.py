from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from telemetry.tools import Status


class Domain(str, Enum):
    TOOL = "tool"
    MODEL = "model"
    RETRIEVAL = "retrieval"
    VALIDATION = "validation"


class ErrorCode(str, Enum):
    TOOL_INVALID_REQUEST = "tool.invalid_request"
    TOOL_DENIED = "tool.denied"
    TOOL_BUDGET_EXHAUSTED = "tool.budget_exhausted"
    TOOL_TIMEOUT = "tool.timeout"
    TOOL_UNAVAILABLE = "tool.unavailable"
    TOOL_INTEGRITY = "tool.integrity_error"
    TOOL_CLOSED = "tool.closed"
    TOOL_UNKNOWN = "tool.unknown"

    MODEL_TRANSPORT = "model.transport"
    MODEL_TIMEOUT = "model.timeout"
    MODEL_RATE_LIMIT = "model.rate_limit"
    MODEL_REFUSAL = "model.refusal"
    MODEL_EMPTY = "model.empty"
    MODEL_MALFORMED = "model.malformed"
    MODEL_SCHEMA_INVALID = "model.schema_invalid"
    MODEL_BUDGET = "model.budget_exhausted"
    MODEL_UNKNOWN = "model.unknown"

    RETRIEVAL_EMPTY = "retrieval.empty"
    RETRIEVAL_AMBIGUOUS = "retrieval.ambiguous"
    RETRIEVAL_SCOPE_MISMATCH = "retrieval.scope_mismatch"
    RETRIEVAL_CHECKPOINT_MISMATCH = "retrieval.checkpoint_mismatch"
    RETRIEVAL_STRATEGY_FAILED = "retrieval.strategy_failed"
    RETRIEVAL_UNKNOWN = "retrieval.unknown"

    VALIDATION_SCHEMA = "validation.schema"
    VALIDATION_UNGROUNDED_CLAIM = "validation.ungrounded_claim"
    VALIDATION_UNKNOWN_HANDLE = "validation.unknown_handle"
    VALIDATION_BUDGET_VIOLATION = "validation.budget_violation"
    VALIDATION_INCONSISTENT_PLAN = "validation.inconsistent_plan"
    VALIDATION_UNKNOWN = "validation.unknown"


class HuntError(RuntimeError):
    def __init__(
        self,
        domain: Domain,
        code: ErrorCode,
        message: str,
        *,
        retryable: bool = False,
        fallback: bool = False,
        cause: Optional[BaseException] = None,
    ):
        super().__init__(message)
        self.domain = domain
        self.code = code
        self.message = message
        self.retryable = retryable
        self.fallback = fallback
        self.cause = cause

    def to_dict(self) -> dict:
        return {
            "domain": self.domain.value,
            "code": self.code.value,
            "message": self.message,
            "retryable": self.retryable,
            "fallback": self.fallback,
            "cause": type(self.cause).__name__ if self.cause else None,
        }


_TOOL_MAP = {
    Status.INVALID: (ErrorCode.TOOL_INVALID_REQUEST, False, True),
    Status.DENIED: (ErrorCode.TOOL_DENIED, False, False),
    Status.BUDGET: (ErrorCode.TOOL_BUDGET_EXHAUSTED, False, True),
    Status.TIMEOUT: (ErrorCode.TOOL_TIMEOUT, True, True),
    Status.UNAVAILABLE: (ErrorCode.TOOL_UNAVAILABLE, True, True),
    Status.INTEGRITY: (ErrorCode.TOOL_INTEGRITY, False, False),
    Status.CLOSED: (ErrorCode.TOOL_CLOSED, False, False),
}


def from_tool_status(status: Status, message: str = "tool call failed") -> HuntError:
    code, retryable, fallback = _TOOL_MAP.get(status, (ErrorCode.TOOL_UNKNOWN, False, True))
    return HuntError(Domain.TOOL, code, f"{message}: {status.value}", retryable=retryable, fallback=fallback)
