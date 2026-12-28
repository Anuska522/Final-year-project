"""Unit tests for the append-only SHA-256 Evidence Store."""

from pathlib import Path

import pytest

from trustsoc.evidence_store import (
    EvidenceIntegrityError,
    EvidenceStore,
    EvidenceTamperError,
)
from trustsoc.integrity import IntegrityLevel
from trustsoc.telemetry import parse_log_entry


def _sample_log(eid: str = "ev-001"):
    return parse_log_entry(
        {
            "evidence_id": eid,
            "source": "zeek",
            "timestamp": "2026-12-28T11:00:00Z",
            "src_ip": "198.51.100.10",
            "dst_ip": "10.0.0.5",
            "dst_port": 22,
            "proto": "tcp",
            "note": "raw untrusted payload",
        }
    )


def test_ingest_and_verify_hash() -> None:
    store = EvidenceStore()
    rec = store.ingest(_sample_log("ev-001"))

    assert len(store) == 1
    assert "ev-001" in store
    assert store.verify_hash("ev-001") is True
    assert store.verify_hash("nonexistent") is False
    assert rec.det_integrity == IntegrityLevel.T1_PARSER_NORMALIZED
    assert rec.adv_integrity == IntegrityLevel.T0_UNTRUSTED_PAYLOAD


def test_append_only_forbids_overwrite() -> None:
    store = EvidenceStore()
    store.ingest(_sample_log("ev-001"))

    with pytest.raises(EvidenceTamperError, match="already exists"):
        store.ingest(_sample_log("ev-001"))


def test_defensive_copy_isolates_internal_state() -> None:
    store = EvidenceStore()
    rec = store.ingest(_sample_log("ev-001"))
    rec.f_det["src_ip"] = "1.2.3.4"

    fresh = store.get("ev-001")
    assert fresh.f_det["src_ip"] == "198.51.100.10"


def test_tampered_internal_record_detected() -> None:
    store = EvidenceStore()
    store.ingest(_sample_log("ev-001"))

    # Simulate direct tampering with underlying stored raw payload
    store._records["ev-001"].raw_payload["src_ip"] = "127.0.0.1"
    assert store.verify_hash("ev-001") is False

    with pytest.raises(EvidenceTamperError, match="integrity check failed"):
        store.get("ev-001")

    # Simulate tampering with stored f_det directly
    store2 = EvidenceStore()
    store2.ingest(_sample_log("ev-002"))
    store2._records["ev-002"].f_det["src_ip"] = "127.0.0.1"
    assert store2.verify_hash("ev-002") is False


def test_missing_evidence_raises_integrity_error() -> None:
    store = EvidenceStore()
    with pytest.raises(EvidenceIntegrityError):
        store.get("missing-id")


def test_jsonl_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    store = EvidenceStore()
    store.ingest_batch([_sample_log("ev-001"), _sample_log("ev-002")])

    audit_path = tmp_path / "evidence.jsonl"
    store.save_jsonl(audit_path)

    reloaded = EvidenceStore.load_jsonl(audit_path)
    assert len(reloaded) == 2
    assert reloaded.verify_hash("ev-001") is True
    assert reloaded.verify_hash("ev-002") is True

    # Tamper with persisted JSONL file
    tampered_text = audit_path.read_text(encoding="utf-8").replace("198.51.100.10", "10.9.9.9", 1)
    audit_path.write_text(tampered_text, encoding="utf-8")

    with pytest.raises(EvidenceTamperError, match="Tampered JSONL"):
        EvidenceStore.load_jsonl(audit_path)
