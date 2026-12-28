"""Append-only, SHA-256 content-addressed Evidence Store (E) for TrustSOC.

Implements Algorithm 1 (Lines 2-3) and Algorithm 2 (Line 3) cryptographic
provenance storage and tamper verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable

from pydantic import BaseModel, ConfigDict

from trustsoc.integrity import IntegrityLevel
from trustsoc.telemetry import SensorSource, StratifiedLog


class EvidenceIntegrityError(KeyError):
    """Raised when a referenced evidence_id does not exist in the Evidence Store."""


class EvidenceTamperError(RuntimeError):
    """Raised on duplicate overwrite attempts or SHA-256 digest verification failures."""


def compute_evidence_digest(
    evidence_id: str,
    source: SensorSource,
    timestamp: str,
    f_det: dict[str, Any],
    f_adv: dict[str, str],
    raw_payload: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 digest binding provenance, stratified fields, and raw log."""
    envelope = {
        "evidence_id": evidence_id,
        "source": source.value,
        "timestamp": timestamp,
        "f_det": f_det,
        "f_adv": f_adv,
        "raw_payload": raw_payload,
    }
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class EvidenceRecord(BaseModel):
    """Immutable stored evidence record with cryptographic provenance."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    source: SensorSource
    timestamp: str
    f_det: dict[str, Any]
    f_adv: dict[str, str]
    raw_payload: dict[str, Any]
    sha256_digest: str
    det_integrity: IntegrityLevel = IntegrityLevel.T1_PARSER_NORMALIZED
    adv_integrity: IntegrityLevel = IntegrityLevel.T0_UNTRUSTED_PAYLOAD


class EvidenceStore:
    """Append-only cryptographic Evidence Store preserving raw telemetry provenance."""

    def __init__(self) -> None:
        self._records: dict[str, EvidenceRecord] = {}
        self._order: list[str] = []

    def __len__(self) -> int:
        return len(self._records)

    def __contains__(self, evidence_id: str) -> bool:
        return evidence_id in self._records

    def ingest(self, stratified: StratifiedLog) -> EvidenceRecord:
        """Persist a stratified log entry into the append-only Evidence Store."""
        if stratified.evidence_id in self._records:
            raise EvidenceTamperError(
                f"Evidence ID {stratified.evidence_id!r} already exists; append-only store forbids overwrite."
            )

        digest = compute_evidence_digest(
            stratified.evidence_id,
            stratified.source,
            stratified.timestamp,
            stratified.f_det,
            stratified.f_adv,
            stratified.raw_payload,
        )
        record = EvidenceRecord(
            evidence_id=stratified.evidence_id,
            source=stratified.source,
            timestamp=stratified.timestamp,
            f_det=deepcopy(stratified.f_det),
            f_adv=deepcopy(stratified.f_adv),
            raw_payload=deepcopy(stratified.raw_payload),
            sha256_digest=digest,
        )
        self._records[stratified.evidence_id] = record
        self._order.append(stratified.evidence_id)
        return record.model_copy(deep=True)

    def ingest_batch(self, items: Iterable[StratifiedLog]) -> list[EvidenceRecord]:
        """Ingest an ordered batch of stratified logs."""
        return [self.ingest(item) for item in items]

    def verify_hash(self, evidence_id: str) -> bool:
        """Verify record existence and SHA-256 integrity without raising."""
        record = self._records.get(evidence_id)
        if record is None:
            return False
        expected = compute_evidence_digest(
            record.evidence_id,
            record.source,
            record.timestamp,
            record.f_det,
            record.f_adv,
            record.raw_payload,
        )
        return hmac.compare_digest(record.sha256_digest, expected)

    def get(self, evidence_id: str) -> EvidenceRecord:
        """Return a deep copy of an evidence record after verifying its digest."""
        if evidence_id not in self._records:
            raise EvidenceIntegrityError(f"Unknown evidence_id: {evidence_id!r}")
        if not self.verify_hash(evidence_id):
            raise EvidenceTamperError(
                f"SHA-256 integrity check failed for evidence_id {evidence_id!r}."
            )
        return self._records[evidence_id].model_copy(deep=True)

    def all_records(self) -> list[EvidenceRecord]:
        """Return all verified evidence records in ingestion order."""
        return [self.get(eid) for eid in self._order]

    def save_jsonl(self, path: Path) -> None:
        """Persist append-only audit log to JSON Lines format."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            for eid in self._order:
                rec = self.get(eid)
                handle.write(rec.model_dump_json() + "\n")

    @classmethod
    def load_jsonl(cls, path: Path) -> EvidenceStore:
        """Reload an EvidenceStore from JSONL and verify all SHA-256 digests."""
        store = cls()
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                rec = EvidenceRecord.model_validate_json(stripped)
                expected = compute_evidence_digest(
                    rec.evidence_id,
                    rec.source,
                    rec.timestamp,
                    rec.f_det,
                    rec.f_adv,
                    rec.raw_payload,
                )
                if not hmac.compare_digest(rec.sha256_digest, expected):
                    raise EvidenceTamperError(
                        f"Tampered JSONL record detected for evidence_id {rec.evidence_id!r}."
                    )
                if rec.evidence_id in store._records:
                    raise EvidenceTamperError(
                        f"Duplicate evidence_id {rec.evidence_id!r} in JSONL audit file."
                    )
                store._records[rec.evidence_id] = rec
                store._order.append(rec.evidence_id)
        return store
