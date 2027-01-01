"""
Direct HTTPX client for TypeSafe Jev ``POST /v1/systemone`` (Phase E1).

Documented API (docs.typesafe.ai, api.typesafe.ai/openapi.json):
  POST https://api.typesafe.ai/v1/systemone
  Authorization: Bearer <key>; JSON body {model, state, questions}
  200 → {model, answers, usage{input_tokens, output_tokens}}
  400 (incl. max_tokens_exceeded), 401, 413, 415, 422, 429, 529, 5xx

Properties
  • Never raises: every outcome is a ``JevCallResult`` with a fixed status.
  • Hard deadline (default 6 s) across all attempts, backoff and body reads;
    per-phase timeouts connect 1 s / read 4 s / write 2 s / pool 1 s, each
    clipped to the remaining deadline.
  • At most ``max_retries`` (≤ 1) retry, only for 429/529/502/503/504 and
    connect-phase failures; never for read timeouts (the request may have
    been processed and billed) or for 4xx request errors.
  • Budget reserved BEFORE every attempt (including the retry); failures
    with unknown usage are charged the full reservation.
  • Response body read is capped at 64 KiB; redirects are never followed.
  • Logs contain status, latency, attempts, model and token counts only —
    never the request body, response body, memory content or API key.
  • Live network use requires ``live_calls_approved``; otherwise only an
    injected transport (httpx.MockTransport in tests) is accepted.
"""

from __future__ import annotations

import json
import logging
import random
import re
import time
from typing import Callable

import httpx

from app.integrations.jev.budget import TokenBudget, estimate_upper_bound_tokens
from app.integrations.jev.normalize import (
    MAX_RESPONSE_BYTES,
    InvalidResponse,
    normalize_response,
    parse_json,
    parse_usage,
)
from app.integrations.jev.questions import QuestionSet
from app.integrations.jev.settings import ALLOWED_BASE_URLS, MODEL_ID_RE, JevSettings
from app.schemas.shadow import JevCallResult

logger = logging.getLogger(__name__)

ENDPOINT_PATH = "/v1/systemone"
USER_AGENT = "smritirakshak-shadow/1"
CONNECT_TIMEOUT = 1.0
READ_TIMEOUT = 4.0
WRITE_TIMEOUT = 2.0
POOL_TIMEOUT = 1.0
MIN_ATTEMPT_SECONDS = 0.5           # don't start an attempt with less time left
RETRY_BACKOFF_SECONDS = 0.25
RETRYABLE_STATUSES = frozenset({"rate_limited", "overloaded", "server_error_retryable", "connect_failed"})
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")
MAX_REQUEST_BYTES = 64 * 1024       # hard cap on the serialised request body; larger is never sent

# Egress guard: called with the exact request body bytes immediately before every send. It must raise to
# block. The default DENIES everything: no privacy gate has independent evidence of passing (H1 failed E1c;
# F2 has no sealed pass yet), so nothing may leave until an approved validator is installed explicitly.
EgressGuard = Callable[[bytes], None]


class EgressDenied(RuntimeError):
    """Raised by an egress guard to block a request. The message must be a fixed check id, never content."""


def deny_all_egress(_body: bytes) -> None:
    raise EgressDenied("no_approved_privacy_gate")


class LiveCallsNotApproved(RuntimeError):
    """Raised at construction when no transport is injected and live calls are not approved."""


class _Attempt:
    __slots__ = ("status", "http_status", "body", "retry_after", "request_id", "retry_class")

    def __init__(self, status, http_status=None, body=None, retry_after=None, request_id=None, retry_class=None):
        self.status = status
        self.http_status = http_status
        self.body = body
        self.retry_after = retry_after
        self.request_id = request_id
        self.retry_class = retry_class


def _parse_retry_after(headers: httpx.Headers) -> float | None:
    ms = headers.get("retry-after-ms")
    raw = headers.get("retry-after")
    try:
        if ms is not None:
            value = float(ms) / 1000.0
        elif raw is not None:
            value = float(raw)
        else:
            return None
    except ValueError:
        return None  # HTTP-date form is not honoured; fall back to fixed backoff
    return value if 0 <= value <= 60 else None


def _classify(status_code: int, body: bytes) -> tuple[str, str | None]:
    if status_code == 400:
        return ("too_large" if b"max_tokens_exceeded" in body[:4096] else "bad_request"), None
    if status_code in (401, 403):
        return "auth_error", None
    if status_code == 413:
        return "too_large", None
    if status_code in (404, 405, 415, 422):
        return "bad_request", None
    if status_code == 429:
        return "rate_limited", "rate_limited"
    if status_code == 529:
        return "overloaded", "overloaded"
    if status_code in (502, 503, 504):
        return "server_error", "server_error_retryable"
    if 500 <= status_code < 600:
        return "server_error", None
    return "invalid_response", None


class JevClient:
    def __init__(
        self,
        settings: JevSettings,
        *,
        transport: httpx.BaseTransport | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = random.random,
        egress_guard: EgressGuard = deny_all_egress,
    ) -> None:
        if settings.base_url not in ALLOWED_BASE_URLS:
            raise ValueError("base URL is not allow-listed")
        if not MODEL_ID_RE.fullmatch(settings.model):
            raise ValueError("model must be a pinned version")
        if not settings.api_key:
            raise ValueError("API key is not configured")
        if transport is None and not settings.live_calls_approved:
            raise LiveCallsNotApproved(
                "Live Jev calls are not approved (SMRITI_JEV_LIVE_CALLS_APPROVED is false)."
            )
        self._settings = settings
        self._egress_guard = egress_guard
        self._monotonic = monotonic
        self._sleep = sleep
        self._jitter = jitter
        self._url = settings.base_url + ENDPOINT_PATH
        self._http = httpx.Client(
            transport=transport,
            follow_redirects=False,
            trust_env=False,          # ignore proxy env vars; destination is fixed
            timeout=httpx.Timeout(connect=CONNECT_TIMEOUT, read=READ_TIMEOUT,
                                  write=WRITE_TIMEOUT, pool=POOL_TIMEOUT),
            # identity: no compressed responses, so the 64 KiB cap bounds decoded size too
            headers={"User-Agent": USER_AGENT, "Accept": "application/json", "Accept-Encoding": "identity"},
        )
        self._auth_header = {"Authorization": f"Bearer {settings.api_key}"}

    def close(self) -> None:
        self._http.close()

    def __repr__(self) -> str:  # never expose the key
        return f"JevClient(model={self._settings.model!r})"

    @staticmethod
    def build_body(model: str, state: dict, qset: QuestionSet) -> bytes:
        payload = {"model": model, "state": state, "questions": qset.wire()}
        return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
                          sort_keys=True).encode("utf-8")

    # ─────────────────────────────────────────────────────────────

    def _attempt(self, body: bytes, remaining: float) -> _Attempt:
        timeout = httpx.Timeout(
            connect=min(CONNECT_TIMEOUT, remaining), read=min(READ_TIMEOUT, remaining),
            write=min(WRITE_TIMEOUT, remaining), pool=min(POOL_TIMEOUT, remaining),
        )
        deadline = self._monotonic() + remaining
        try:
            request = self._http.build_request(
                "POST", self._url, content=body, timeout=timeout,
                headers={**self._auth_header, "Content-Type": "application/json"},
            )
            response = self._http.send(request, stream=True)
        except (httpx.ConnectTimeout, httpx.PoolTimeout):
            return _Attempt("timeout", retry_class="connect_failed")
        except httpx.ConnectError:
            return _Attempt("connection_error", retry_class="connect_failed")
        except httpx.TimeoutException:
            return _Attempt("timeout")
        except httpx.TransportError:
            return _Attempt("connection_error")

        try:
            request_id = response.headers.get("x-typesafe-request-id")
            if request_id is not None and not _REQUEST_ID_RE.fullmatch(request_id):
                request_id = None
            chunks: list[bytes] = []
            size = 0
            too_big = False
            declared = response.headers.get("content-length")
            if declared is not None and declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
                too_big = True
            try:
                for chunk in ([] if too_big else response.iter_bytes()):
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        too_big = True
                        break
                    chunks.append(chunk)
                    if self._monotonic() > deadline:
                        return _Attempt("timeout", http_status=response.status_code, request_id=request_id)
            except httpx.TimeoutException:
                return _Attempt("timeout", http_status=response.status_code, request_id=request_id)
            except httpx.TransportError:
                return _Attempt("connection_error", http_status=response.status_code, request_id=request_id)
            body_bytes = b"".join(chunks)
            if response.status_code == 200:
                if too_big:
                    return _Attempt("invalid_response", 200, request_id=request_id, body=None,
                                    retry_class="body_too_large")
                return _Attempt("ok", 200, body=body_bytes, request_id=request_id)
            status, retry_class = _classify(response.status_code, body_bytes)
            return _Attempt(status, response.status_code, retry_after=_parse_retry_after(response.headers),
                            request_id=request_id, retry_class=retry_class)
        finally:
            response.close()

    def evaluate(self, state: dict, qset: QuestionSet, budget: TokenBudget) -> JevCallResult:
        """Run one shadow evaluation. Never raises."""
        start = self._monotonic()
        try:
            return self._evaluate(state, qset, budget, start)
        except Exception as exc:  # defensive: the shadow path must never raise
            logger.error("Jev shadow evaluation internal error (error=%s).", type(exc).__name__)
            return JevCallResult(status="internal_error", attempts=0,
                                 latency_ms=(self._monotonic() - start) * 1000.0)

    def _evaluate(self, state: dict, qset: QuestionSet, budget: TokenBudget, start: float) -> JevCallResult:
        settings = self._settings
        body = self.build_body(settings.model, state, qset)
        if len(body) > MAX_REQUEST_BYTES:
            return self._finish(start, 0, 0, 0, "too_large", _Attempt("too_large"), invalid_reason="request_too_large")
        try:
            self._egress_guard(body)
        except Exception:  # any guard failure blocks; never echo the guard's message (could hold content)
            return self._finish(start, 0, 0, 0, "egress_blocked", _Attempt("egress_blocked"),
                                invalid_reason="egress_guard")
        estimate = estimate_upper_bound_tokens(body)
        deadline = start + settings.total_timeout_s
        attempts = reserved_total = charged_total = 0
        last: _Attempt | None = None

        while attempts <= settings.max_retries:
            remaining = deadline - self._monotonic()
            if remaining < MIN_ATTEMPT_SECONDS:
                break
            reservation = budget.reserve(estimate)
            if reservation is None:
                if last is None:
                    last = _Attempt("budget_exhausted")
                break
            attempts += 1
            reserved_total += estimate
            last = self._attempt(body, remaining)

            if last.status == "ok":
                try:
                    data = parse_json(last.body or b"")
                    input_tokens, output_tokens = parse_usage(data)
                except InvalidResponse as exc:
                    budget.settle(reservation, None)
                    charged_total += estimate
                    return self._finish(start, attempts, reserved_total, charged_total,
                                        "invalid_response", last, invalid_reason=exc.reason)
                budget.settle(reservation, input_tokens, output_tokens)
                charged_total += input_tokens
                try:
                    assessment = normalize_response(data, qset, settings.model)
                except InvalidResponse as exc:
                    return self._finish(start, attempts, reserved_total, charged_total,
                                        "invalid_response", last, invalid_reason=exc.reason,
                                        tokens=(input_tokens, output_tokens))
                return self._finish(start, attempts, reserved_total, charged_total, "ok", last,
                                    tokens=(input_tokens, output_tokens), assessment=assessment)

            # Failure: usage unknown → charge the full reservation (conservative).
            budget.settle(reservation, None)
            charged_total += estimate
            if last.retry_class not in RETRYABLE_STATUSES or attempts > settings.max_retries:
                break
            delay = last.retry_after if last.retry_after is not None else RETRY_BACKOFF_SECONDS * (1 + self._jitter())
            if self._monotonic() + delay + MIN_ATTEMPT_SECONDS > deadline:
                break
            self._sleep(delay)

        if last is None:
            last = _Attempt("timeout")
        reason = "body_too_large" if last.retry_class == "body_too_large" else None
        return self._finish(start, attempts, reserved_total, charged_total, last.status, last,
                            invalid_reason=reason)

    def _finish(self, start, attempts, reserved, charged, status, attempt: _Attempt, *,
                invalid_reason=None, tokens=None, assessment=None) -> JevCallResult:
        latency_ms = (self._monotonic() - start) * 1000.0
        result = JevCallResult(
            status=status,
            attempts=attempts,
            latency_ms=latency_ms,
            http_status=attempt.http_status,
            input_tokens=tokens[0] if tokens else None,
            output_tokens=tokens[1] if tokens else None,
            reserved_tokens=reserved,
            charged_tokens=charged,
            provider_request_id=attempt.request_id,
            invalid_reason=invalid_reason,
            assessment=assessment,
        )
        logger.info(
            "Jev shadow call status=%s attempts=%d latency_ms=%.1f http=%s input_tokens=%s reason=%s",
            status, attempts, latency_ms, attempt.http_status, result.input_tokens, invalid_reason or "-",
        )
        return result
