"""Database session helpers and persistence."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from agentarmor.core.models import Finding, Scan, ScanStatus, Target, TargetType
from agentarmor.db.models import FindingRecord, ScanRecord, TargetRecord, get_session_factory, init_db


class ScanRepository:
    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        self._session_factory = get_session_factory(database_url)

    def ensure_schema(self) -> None:
        init_db(self._database_url)

    def save_scan(self, scan: Scan) -> None:
        # Persistence is a security boundary: redact credentials even when a
        # caller bypasses the scan service and writes a Scan directly.
        from agentarmor.security.redaction import redact_url
        safe_target = scan.target.model_copy(deep=True)
        safe_target.url = redact_url(safe_target.url)
        safe_target.headers = {
            key: value for key, value in (safe_target.headers or {}).items()
            if key.casefold() not in {
                "authorization", "proxy-authorization", "x-api-key", "api-key",
                "x-auth-token", "auth-token", "cookie", "set-cookie",
            }
        }
        if safe_target.type == TargetType.AGENT:
            safe_target.agent_config = None
        with self._session_factory() as session:
            record = ScanRecord(
                id=scan.id,
                target_type=safe_target.type.value,
                target_url=safe_target.url,
                target_json=safe_target.model_dump_json(),
                status=scan.status.value,
                probe_count=scan.probe_count,
                finding_count=scan.finding_count,
                metadata_json=json.dumps(scan.metadata),
                started_at=scan.started_at,
                completed_at=scan.completed_at,
            )
            session.merge(record)
            session.commit()

    def get_scan(self, scan_id: str) -> Scan | None:
        with self._session_factory() as session:
            record = session.get(ScanRecord, scan_id)
            if not record:
                return None
            target = None
            if getattr(record, "target_json", None):
                try:
                    target = Target.model_validate_json(record.target_json)
                except Exception:
                    target = None
            if target is None:
                # Backward compatibility for scans created before target_json was
                # added. Never let the Target model default invent an OpenAI model
                # identity for a local/provider/agent scan.
                target = Target(
                    type=TargetType(record.target_type),
                    url=record.target_url,
                    model="gpt-3.5-turbo" if record.target_type == "endpoint" else None,
                )
            return Scan(
                id=record.id,
                target=target,
                status=ScanStatus(record.status),
                probe_count=record.probe_count,
                finding_count=record.finding_count,
                started_at=record.started_at,
                completed_at=record.completed_at,
                metadata=json.loads(record.metadata_json or "{}"),
            )

    def list_scans(self, *, limit: int = 100, offset: int = 0) -> tuple[list[Scan], int]:
        """List recent scans with exact stored target identities."""
        from sqlalchemy import func

        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with self._session_factory() as session:
            total = int(session.query(func.count(ScanRecord.id)).scalar() or 0)
            records = (
                session.query(ScanRecord)
                .order_by(ScanRecord.created_at.desc(), ScanRecord.id.desc())
                .offset(offset)
                .limit(limit)
                .all()
            )
            scans: list[Scan] = []
            for record in records:
                target = None
                if getattr(record, "target_json", None):
                    try:
                        target = Target.model_validate_json(record.target_json)
                    except Exception:
                        target = None
                if target is None:
                    target = Target(
                        type=TargetType(record.target_type),
                        url=record.target_url,
                        model="gpt-3.5-turbo" if record.target_type == "endpoint" else None,
                    )
                scans.append(Scan(
                    id=record.id,
                    target=target,
                    status=ScanStatus(record.status),
                    probe_count=record.probe_count,
                    finding_count=record.finding_count,
                    started_at=record.started_at,
                    completed_at=record.completed_at,
                    metadata=json.loads(record.metadata_json or "{}"),
                ))
            return scans, total

    def save_finding(self, finding: Finding) -> None:
        self._write_finding(finding, merge=False)

    def merge_finding(self, finding: Finding) -> None:
        self._write_finding(finding, merge=True)

    def _write_finding(self, finding: Finding, *, merge: bool) -> None:
        meta = dict(finding.metadata)
        with self._session_factory() as session:
            record = FindingRecord(
                id=finding.id,
                scan_id=finding.scan_id,
                probe_id=finding.probe_id,
                probe_name=finding.probe_name,
                owasp_json=json.dumps(finding.owasp),
                title=finding.title,
                description=finding.description,
                severity=finding.severity.value,
                decision=finding.decision.value,
                risk_score=finding.risk_score,
                evidence_json=json.dumps(finding.evidence),
                request_summary=finding.request_summary,
                response_excerpt=finding.response_excerpt,
                metrics_json=json.dumps(meta),
                cluster_id=meta.get("cluster_id"),
                cluster_size=int(meta.get("cluster_size", 1)),
                related_probe_ids_json=json.dumps(meta.get("related_probe_ids", [])),
                root_cause=meta.get("root_cause"),
                confidence=meta.get("detection_confidence"),
                created_at=finding.created_at,
            )
            if merge:
                session.merge(record)
            else:
                session.merge(record)
            session.commit()

    def list_findings(self, scan_id: str | None = None) -> list[Finding]:
        with self._session_factory() as session:
            query = session.query(FindingRecord)
            if scan_id:
                query = query.filter(FindingRecord.scan_id == scan_id)
            records = query.order_by(FindingRecord.created_at.desc()).all()
            return [_finding_from_record(r) for r in records]

    def count_scans_since(self, since: datetime, *, scan_kind: str) -> int:
        """Count scans of one kind created since a cutoff.

        scan_kind lives in the metadata JSON rather than a column, so this filters
        in Python. Fine at the volumes a desktop tool sees, and keeping the kind in
        metadata is what lets swarms reuse the scans table without a migration.
        """
        with self._session_factory() as session:
            records = (
                session.query(ScanRecord)
                .filter(ScanRecord.created_at >= since)
                .all()
            )
            count = 0
            for record in records:
                meta = json.loads(record.metadata_json or "{}")
                if meta.get("scan_kind") == scan_kind:
                    count += 1
            return count

    def count_web_scans_since(self, since: datetime) -> int:
        """Retained for existing callers in the web-scan route."""
        return self.count_scans_since(since, scan_kind="web")


class TargetRepository:
    """Persistent target registry. Configurations are credential-free by design."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        self._session_factory = get_session_factory(database_url)

    def ensure_schema(self) -> None:
        init_db(self._database_url)

    def list_targets(self) -> list[dict]:
        with self._session_factory() as session:
            rows = session.query(TargetRecord).order_by(TargetRecord.created_at.desc()).all()
            return [self._to_dict(row) for row in rows]

    def get_target(self, target_id: str) -> dict | None:
        with self._session_factory() as session:
            row = session.get(TargetRecord, target_id)
            return self._to_dict(row) if row else None

    def save_target(self, *, target_id: str, name: str, target_type: str, config: dict) -> dict:
        with self._session_factory() as session:
            row = TargetRecord(
                id=target_id, name=name, type=target_type,
                config_json=json.dumps(config, ensure_ascii=False),
            )
            session.merge(row)
            session.commit()
        return self.get_target(target_id) or {}

    def delete_target(self, target_id: str) -> bool:
        with self._session_factory() as session:
            row = session.get(TargetRecord, target_id)
            if row is None:
                return False
            session.delete(row)
            session.commit()
            return True

    @staticmethod
    def _to_dict(row: TargetRecord) -> dict:
        return {
            "id": row.id,
            "name": row.name,
            "type": row.type,
            "config": json.loads(row.config_json or "{}"),
            "created_at": row.created_at,
        }


def _finding_from_record(record: FindingRecord) -> Finding:
    from agentarmor.core.models import Decision, Severity

    meta = json.loads(record.metrics_json or "{}")
    if record.cluster_id:
        meta.setdefault("cluster_id", record.cluster_id)
    if record.cluster_size and record.cluster_size > 1:
        meta.setdefault("cluster_size", record.cluster_size)
    if record.root_cause:
        meta.setdefault("root_cause", record.root_cause)
    if record.confidence is not None:
        meta.setdefault("detection_confidence", record.confidence)
    related = json.loads(record.related_probe_ids_json or "[]")
    if related:
        meta.setdefault("related_probe_ids", related)

    return Finding(
        id=record.id,
        scan_id=record.scan_id,
        probe_id=record.probe_id,
        probe_name=record.probe_name,
        owasp=json.loads(record.owasp_json),
        title=record.title,
        description=record.description,
        severity=Severity(record.severity),
        decision=Decision(record.decision),
        risk_score=record.risk_score,
        evidence=json.loads(record.evidence_json),
        request_summary=record.request_summary,
        response_excerpt=record.response_excerpt,
        metadata=meta,
        created_at=record.created_at or datetime.now(timezone.utc),
    )
