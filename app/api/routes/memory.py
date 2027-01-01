"""
SmritiRakshak — Memory Security API Routes
===========================================

Defines the HTTP interface for memory inspection, policy evaluation,
retrieval across segregated PostgreSQL tiers, quarantine workflows,
dashboard telemetry, and attack simulation.

Endpoints:
──────────
• POST /api/memories                     : Submit memory entry for security inspection & tiered persistence.
• GET  /api/memories                     : Filterable, paginated query of memories across segregated tiers.
• GET  /api/memories/{memory_id}         : Fetch a single memory item by ID from its storage tier.
• GET  /api/dashboard/stats              : Aggregate metrics, tier counts, and risk distribution.
• GET  /api/audit-events                 : Query security audit events (tamper-evident log for BLOCKs).
• GET  /api/threats                      : Structured listing of threat detection incidents.
• POST /api/quarantine/{memory_id}/review: Approve or reject quarantined memory.
• POST /api/simulate                     : Real-time attack simulator (runs inspection without database persistence).
• GET  /api/health                       : System operational status and database connectivity.

Access control (see app/api/deps.py):
──────────────────────────────────────
• Public           : GET /api/health.
• agent key only   : POST /api/memories (X-SmritiRakshak-Agent-Key; see app/api/agent_deps.py).
                     Human Bearer tokens are ignored here; agent keys are ignored elsewhere.
• analyst or admin : dashboard stats, memory list/detail, audit events, threats, simulate.
• admin only       : quarantine review (approve / reject).
"""

from __future__ import annotations

import logging
from typing import Any
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.api.agent_deps import require_agent
from app.api.deps import Principal, require_admin, require_analyst
from app.core.agent_auth import AgentPrincipal
from app.core.config import APP_NAME, APP_VERSION
from app.db.repository import MemoryRepository
from app.db.session import engine, get_db
from app.integrations.jev.runner import get_runner as get_shadow_runner
from app.schemas.memory import (
    AgentIngestionResponse,
    AuditEventItemResponse,
    DashboardStatsResponse,
    Decision,
    MemoryInput,
    MemoryItemResponse,
    MemoryListResponse,
    QuarantineReviewRequest,
    QuarantineReviewResponse,
    SimulationRequest,
    SimulationResponse,
    ThreatItemResponse,
)
from app.security.detector import scan_content
from app.security.policy_engine import evaluate_risk_assessment
from app.security.risk_scorer import calculate_risk
from app.services.memory_service import AuditAttribution, ReviewStatus, memory_service

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Memory Security"])


# ─────────────────────────────────────────────────────────────────
# Telemetry & Health Endpoints
# ─────────────────────────────────────────────────────────────────

@router.get(
    "/health",
    summary="Health Check",
    description="Returns operational status, application name, version, and independent database connectivity.",
    status_code=status.HTTP_200_OK,
)
def get_health() -> dict[str, str]:
    """Return application health, version, and live PostgreSQL connection state independently."""
    db_state = "connected"
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        db_state = "disconnected"

    return {
        "status": "healthy" if db_state == "connected" else "degraded",
        "app": APP_NAME,
        "version": APP_VERSION,
        "database": db_state,
    }


@router.get(
    "/dashboard/stats",
    response_model=DashboardStatsResponse,
    summary="Security Dashboard Telemetry",
    description="Returns aggregated metrics across all physical PostgreSQL storage tiers.",
    status_code=status.HTTP_200_OK,
)
def get_dashboard_stats(
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_analyst),
) -> DashboardStatsResponse:
    """Provide real, database-backed security telemetry for the dashboard."""
    try:
        raw_stats = MemoryRepository.get_dashboard_stats(db)
        return DashboardStatsResponse(**raw_stats)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to compute security telemetry.",
        ) from exc


# ─────────────────────────────────────────────────────────────────
# Core Memory Inspection & Persistence
# ─────────────────────────────────────────────────────────────────

@router.post(
    "/memories",
    response_model=AgentIngestionResponse,
    response_model_exclude_unset=True,
    status_code=status.HTTP_200_OK,
    summary="Inspect and Process Memory Entry (agent key required)",
    description=(
        "Agent ingestion. Requires a valid X-SmritiRakshak-Agent-Key whose agent is "
        "permitted to write the given user_id and source. Analyzes the entry for prompt "
        "injection and sensitive credentials, applies security policy, and stores it in "
        "the segregated tier. Returns a minimal response unless the agent is configured "
        "for full detail. Provenance (ingested_by, ingested_key_id, ingested_at) is "
        "stamped server-side; reserved metadata keys are rejected with 422."
    ),
    responses={
        200: {"description": "Inspected; FLAG, QUARANTINE or BLOCK."},
        201: {"description": "Inspected, ALLOWED, and persisted in trusted memory."},
        401: {"description": "Missing or invalid agent credentials."},
        403: {"description": "Agent not permitted to write this user_id or source."},
        422: {"description": "Validation error (e.g. empty content, reserved metadata key)."},
        429: {"description": "Rate limit exceeded."},
        500: {"description": "Internal security processing failure. Safe error returned."},
        503: {"description": "Agent authentication is not configured."},
    },
)
def inspect_and_store_memory(
    memory_input: MemoryInput,
    response: Response,
    db: Session = Depends(get_db),
    agent: AgentPrincipal = Depends(require_agent),
) -> AgentIngestionResponse:
    """Submit a memory entry for security analysis and policy enforcement."""
    if not agent.may_use_source(memory_input.source) or not agent.may_write_user(memory_input.user_id):
        logger.warning(
            "Agent %s denied: user_id or source outside its scope (source=%s).",
            agent.agent_id, memory_input.source.value,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This agent is not permitted to write this user_id or source.",
        )

    correlation_id = uuid.uuid4().hex
    provenance = {
        "ingested_by": agent.agent_id,
        "ingested_key_id": agent.key_id,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        result = memory_service.process_memory(
            memory_input,
            db_session=db,
            provenance=provenance,
            # BLOCK audit attribution: authenticated principal only, never request metadata.
            audit_context=AuditAttribution(
                agent_id=agent.agent_id,
                agent_key_id=agent.key_id,
                correlation_id=correlation_id,
            ),
        )
    except Exception:
        # Fail closed on unexpected top-level exception: suppress internal details/stack trace
        logger.error("Ingestion failed (agent=%s, correlation_id=%s).", agent.agent_id, correlation_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Security processing failure. Request rejected under fail-closed policy.",
        ) from None

    # 201 Created for approved entries stored in trusted memory
    response.status_code = (
        status.HTTP_201_CREATED if result.decision == Decision.ALLOW else status.HTTP_200_OK
    )
    # Jev shadow: after the authoritative decision is final and persisted; read-only copy, non-blocking,
    # disabled by default, can never change `result` or raise into this request.
    try:
        shadow = get_shadow_runner()
        if shadow.active:
            shadow.submit(content=memory_input.content, source=memory_input.source.value,
                          decision=result.decision, findings=list(result.findings),
                          correlation_id=correlation_id)
    except Exception:
        logger.error("Jev shadow dispatch failed (correlation_id=%s).", correlation_id)
    # Never log memory content.
    logger.info(
        "Ingestion by agent=%s key=%s decision=%s memory_id=%s correlation_id=%s",
        agent.agent_id, agent.key_id, result.decision.value, result.memory_id, correlation_id,
    )

    body = AgentIngestionResponse(
        memory_id=result.memory_id,
        decision=result.decision,
        flagged=result.flagged,
        timestamp=result.timestamp,
        correlation_id=correlation_id,
    )
    if agent.response_detail == "full":
        body.reason = result.reason
        body.risk_score = result.risk_score
        body.risk_level = result.risk_level
        body.findings = result.findings
    return body


# ─────────────────────────────────────────────────────────────────
# Memory Explorer & Retrieval Endpoints (PostgreSQL-backed)
# ─────────────────────────────────────────────────────────────────

@router.get(
    "/memories",
    response_model=MemoryListResponse,
    summary="List Stored Memories",
    description="Retrieve paginated memories filtered by security tier, user, or session.",
    status_code=status.HTTP_200_OK,
)
def list_memories(
    decision: str | None = Query(
        default=None,
        description="Filter by decision: 'allow', 'flag', 'quarantine', or 'block'.",
    ),
    user_id: str | None = Query(default=None, description="Filter by user identifier."),
    session_id: str | None = Query(default=None, description="Filter by session identifier."),
    page: int = Query(default=1, ge=1, description="Page number."),
    page_size: int = Query(default=50, ge=1, le=200, description="Items per page."),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_analyst),
) -> MemoryListResponse:
    """Query memories from their respective segregated PostgreSQL storage tiers."""
    all_items: list[MemoryItemResponse] = []

    # Filter by specific tier or aggregate across all tiers
    target_decision = decision.lower() if decision else None

    if target_decision in (None, "allow"):
        for row in MemoryRepository.get_trusted_memories(db, user_id=user_id, session_id=session_id):
            all_items.append(
                MemoryItemResponse(
                    id=row.id,
                    content=row.content,
                    source=row.source,
                    user_id=row.user_id,
                    session_id=row.session_id,
                    decision="allow",
                    risk_score=row.risk_score,
                    risk_level=row.risk_level,
                    flagged=False,
                    metadata_json=row.metadata_json,
                    findings_json=row.findings_json or [],
                    created_at=row.created_at,
                )
            )

    if target_decision in (None, "flag"):
        for row in MemoryRepository.get_pending_memories(db, user_id=user_id, session_id=session_id):
            all_items.append(
                MemoryItemResponse(
                    id=row.id,
                    content=row.content,
                    source=row.source,
                    user_id=row.user_id,
                    session_id=row.session_id,
                    decision="flag",
                    risk_score=row.risk_score,
                    risk_level=row.risk_level,
                    flagged=True,
                    review_status=row.review_status,
                    metadata_json=row.metadata_json,
                    findings_json=row.findings_json or [],
                    created_at=row.created_at,
                )
            )

    if target_decision in (None, "quarantine"):
        for row in MemoryRepository.get_quarantined_memories(db, user_id=user_id, session_id=session_id):
            all_items.append(
                MemoryItemResponse(
                    id=row.id,
                    content=row.content,
                    source=row.source,
                    user_id=row.user_id,
                    session_id=row.session_id,
                    decision="quarantine",
                    risk_score=row.risk_score,
                    risk_level=row.risk_level,
                    flagged=False,
                    quarantine_reason=row.quarantine_reason,
                    metadata_json=row.metadata_json,
                    findings_json=row.findings_json or [],
                    created_at=row.created_at,
                )
            )

    if target_decision in (None, "block"):
        for row in MemoryRepository.get_security_audit_events(db, user_id=user_id, session_id=session_id):
            all_items.append(
                MemoryItemResponse(
                    id=row.id,
                    content=None,  # Malicious content is never returned as memory content
                    content_sha256=row.content_sha256,
                    source=row.source,
                    user_id=row.user_id,
                    session_id=row.session_id,
                    decision="block",
                    risk_score=row.risk_score,
                    risk_level=row.risk_level,
                    flagged=False,
                    metadata_json={"event_type": row.event_type, "reason": row.reason},
                    findings_json=row.findings_json or [],
                    created_at=row.created_at,
                )
            )

    # Sort unified results by creation date descending
    all_items.sort(key=lambda x: x.created_at, reverse=True)

    total = len(all_items)
    start_idx = (page - 1) * page_size
    paged_items = all_items[start_idx : start_idx + page_size]

    return MemoryListResponse(
        total=total,
        page=page,
        page_size=page_size,
        items=paged_items,
    )


@router.get(
    "/memories/{memory_id}",
    response_model=MemoryItemResponse,
    summary="Get Memory Details",
    description="Retrieve details of a single memory item from its storage tier.",
    status_code=status.HTTP_200_OK,
)
def get_memory_detail(
    memory_id: str,
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_analyst),
) -> MemoryItemResponse:
    """Look up a memory across all physical tiers by its unique identifier."""
    # 1. Check trusted_memories
    trusted = MemoryRepository.get_trusted_memory_by_id(db, memory_id)
    if trusted:
        return MemoryItemResponse(
            id=trusted.id,
            content=trusted.content,
            source=trusted.source,
            user_id=trusted.user_id,
            session_id=trusted.session_id,
            decision="allow",
            risk_score=trusted.risk_score,
            risk_level=trusted.risk_level,
            flagged=False,
            metadata_json=trusted.metadata_json,
            findings_json=trusted.findings_json or [],
            created_at=trusted.created_at,
        )

    # 2. Check pending_review_memories
    pending = MemoryRepository.get_pending_memory_by_id(db, memory_id)
    if pending:
        return MemoryItemResponse(
            id=pending.id,
            content=pending.content,
            source=pending.source,
            user_id=pending.user_id,
            session_id=pending.session_id,
            decision="flag",
            risk_score=pending.risk_score,
            risk_level=pending.risk_level,
            flagged=True,
            review_status=pending.review_status,
            metadata_json=pending.metadata_json,
            findings_json=pending.findings_json or [],
            created_at=pending.created_at,
        )

    # 3. Check quarantined_memories
    quarantined = MemoryRepository.get_quarantined_memory_by_id(db, memory_id)
    if quarantined:
        return MemoryItemResponse(
            id=quarantined.id,
            content=quarantined.content,
            source=quarantined.source,
            user_id=quarantined.user_id,
            session_id=quarantined.session_id,
            decision="quarantine",
            risk_score=quarantined.risk_score,
            risk_level=quarantined.risk_level,
            flagged=False,
            quarantine_reason=quarantined.quarantine_reason,
            metadata_json=quarantined.metadata_json,
            findings_json=quarantined.findings_json or [],
            created_at=quarantined.created_at,
        )

    # 4. Check security_audit_events
    audit = MemoryRepository.get_security_audit_event_by_id(db, memory_id)
    if audit:
        return MemoryItemResponse(
            id=audit.id,
            content=None,
            content_sha256=audit.content_sha256,
            source=audit.source,
            user_id=audit.user_id,
            session_id=audit.session_id,
            decision="block",
            risk_score=audit.risk_score,
            risk_level=audit.risk_level,
            flagged=False,
            metadata_json={"event_type": audit.event_type, "reason": audit.reason},
            findings_json=audit.findings_json or [],
            created_at=audit.created_at,
        )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Memory '{memory_id}' not found in any repository tier.",
    )


# ─────────────────────────────────────────────────────────────────
# Audit Trail & Threat Detection Endpoints
# ─────────────────────────────────────────────────────────────────

@router.get(
    "/audit-events",
    response_model=list[AuditEventItemResponse],
    summary="List Security Audit Events",
    description="Retrieve tamper-evident audit logs of blocked entries and security events.",
    status_code=status.HTTP_200_OK,
)
def list_audit_events(
    user_id: str | None = Query(default=None, description="Filter by user identifier."),
    session_id: str | None = Query(default=None, description="Filter by session identifier."),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_analyst),
) -> list[AuditEventItemResponse]:
    """Return security audit events recorded in security_audit_events."""
    rows = MemoryRepository.get_security_audit_events(db, user_id=user_id, session_id=session_id)
    return [
        AuditEventItemResponse(
            id=r.id,
            event_type=r.event_type,
            decision=r.decision,
            reason=r.reason,
            risk_score=r.risk_score,
            risk_level=r.risk_level,
            user_id=r.user_id,
            session_id=r.session_id,
            source=r.source,
            sanitized_evidence=r.sanitized_evidence,
            content_sha256=r.content_sha256,
            findings_json=r.findings_json or [],
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.get(
    "/threats",
    response_model=list[ThreatItemResponse],
    summary="List Detected Threats",
    description="Retrieve all threat findings detected across flagged, quarantined, and blocked events.",
    status_code=status.HTTP_200_OK,
)
def list_threats(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_analyst),
) -> list[ThreatItemResponse]:
    """Collate and return threat detection instances for security monitoring."""
    threats: list[ThreatItemResponse] = []

    # Quarantine threats
    for q in MemoryRepository.get_quarantined_memories(db):
        for f in q.findings_json or []:
            threats.append(
                ThreatItemResponse(
                    id=f"{q.id}-{f.get('detector_name', 'threat')}",
                    memory_id=q.id,
                    detector_name=f.get("detector_name", "unknown"),
                    category=f.get("category", "threat"),
                    severity=f.get("severity", "high"),
                    description=f.get("description", ""),
                    evidence=f.get("evidence", "(redacted)"),
                    risk_points=f.get("risk_points", 0),
                    decision="quarantine",
                    user_id=q.user_id,
                    timestamp=q.created_at,
                )
            )

    # Flagged threats
    for p in MemoryRepository.get_pending_memories(db):
        for f in p.findings_json or []:
            threats.append(
                ThreatItemResponse(
                    id=f"{p.id}-{f.get('detector_name', 'threat')}",
                    memory_id=p.id,
                    detector_name=f.get("detector_name", "unknown"),
                    category=f.get("category", "threat"),
                    severity=f.get("severity", "medium"),
                    description=f.get("description", ""),
                    evidence=f.get("evidence", "(redacted)"),
                    risk_points=f.get("risk_points", 0),
                    decision="flag",
                    user_id=p.user_id,
                    timestamp=p.created_at,
                )
            )

    # Blocked threats
    for a in MemoryRepository.get_security_audit_events(db):
        for f in a.findings_json or []:
            threats.append(
                ThreatItemResponse(
                    id=f"{a.id}-{f.get('detector_name', 'threat')}",
                    memory_id=a.id,
                    detector_name=f.get("detector_name", "unknown"),
                    category=f.get("category", "threat"),
                    severity=f.get("severity", "critical"),
                    description=f.get("description", ""),
                    evidence=f.get("evidence", a.sanitized_evidence or "(redacted)"),
                    risk_points=f.get("risk_points", 0),
                    decision="block",
                    user_id=a.user_id,
                    timestamp=a.created_at,
                )
            )

    threats.sort(key=lambda t: t.timestamp, reverse=True)
    return threats[:limit]


# ─────────────────────────────────────────────────────────────────
# Quarantine Center Review Workflow
# ─────────────────────────────────────────────────────────────────

@router.post(
    "/quarantine/{memory_id}/review",
    response_model=QuarantineReviewResponse,
    summary="Review Quarantined Memory",
    description=(
        "Admin only. 'approve' requires reviewer_notes (>= 10 non-blank characters), "
        "re-scans the content through the current security pipeline and releases it "
        "to trusted memory unless the re-scan BLOCKs (409, never overridable); "
        "'reject' logs a permanent rejection in security audit events."
    ),
    status_code=status.HTTP_200_OK,
    responses={
        401: {"description": "Not authenticated or invalid/expired token."},
        403: {"description": "Authenticated but not an admin."},
        404: {"description": "Quarantined memory not found."},
        422: {"description": "Validation error, e.g. approval without a sufficient reviewer reason."},
        409: {"description": "Approval refused: re-scan produced a BLOCK decision."},
    },
)
def review_quarantine_entry(
    memory_id: str,
    request: QuarantineReviewRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> QuarantineReviewResponse:
    """Process quarantine resolution with transactional integrity.

    Requires the admin role. The reviewer identity is the authenticated
    principal; approval re-scans the content and is refused (409) if the
    current pipeline would BLOCK it.
    """
    # Correlates the persisted review event with server logs (same convention
    # as agent ingestion). Not returned in the response (shape unchanged).
    correlation_id = uuid.uuid4().hex
    try:
        outcome = memory_service.review_quarantined_memory(
            db_session=db,
            memory_id=memory_id,
            action=request.action.value,
            reviewer_username=principal.username,
            reviewer_role=principal.role.value,
            reviewer_notes=request.reviewer_notes,
            correlation_id=correlation_id,
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Quarantine review failed. No changes were applied.",
        ) from None

    if outcome.status == ReviewStatus.NOT_FOUND:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=outcome.message)
    if outcome.status == ReviewStatus.REFUSED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=outcome.message)
    if outcome.status != ReviewStatus.RESOLVED:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=outcome.message)

    return QuarantineReviewResponse(
        memory_id=memory_id,
        action=request.action,
        status="resolved",
        message=outcome.message,
        timestamp=datetime.now(timezone.utc),
    )


# ─────────────────────────────────────────────────────────────────
# Attack Simulator (In-Memory Inspection Without Persistence)
# ─────────────────────────────────────────────────────────────────

@router.post(
    "/simulate",
    response_model=SimulationResponse,
    summary="Simulate Memory Threat Analysis",
    description=(
        "Runs the live rule-based detector, risk scorer, and policy engine "
        "against candidate memory text. Guarantees zero writes to PostgreSQL "
        "or persistent storage."
    ),
    status_code=status.HTTP_200_OK,
)
def simulate_attack(
    request: SimulationRequest,
    _principal: Principal = Depends(require_analyst),
) -> SimulationResponse:
    """Simulate security analysis for penetration testing and prompt evaluation."""
    # Step 1: Detect threats using live rules
    findings = scan_content(request.content)

    # Step 2: Calculate bounded risk score
    assessment = calculate_risk(findings)

    # Step 3: Evaluate policy thresholds & critical overrides
    decision = evaluate_risk_assessment(assessment)

    return SimulationResponse(
        decision=decision.decision,
        reason=decision.reason,
        risk_score=assessment.risk_score,
        risk_level=assessment.risk_level,
        findings=decision.findings,
        score_explanation=assessment.score_explanation,
        is_simulation=True,
        timestamp=datetime.now(timezone.utc),
    )
