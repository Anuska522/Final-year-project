"""Append-only, SHA-256 content-addressed & Merkle-authenticated Evidence Store (E).

Implements Algorithm 1 (Lines 2-3) and Algorithm 2 (Line 3) cryptographic
provenance storage, hash-chained ledger integrity, and RFC-6962-style domain-separated
binary Merkle inclusion proofs for tamper-evident forensic auditing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from trustsoc.integrity import IntegrityLevel
from trustsoc.telemetry import SensorSource, StratifiedLog

_GENESIS_CHAIN_HASH = "0" * 64


class EvidenceIntegrityError(KeyError):
    """Raised when a referenced evidence_id does not exist in the Evidence Store."""


class EvidenceTamperError(RuntimeError):
    """Raised on duplicate overwrite attempts or cryptographic verification failures."""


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


def compute_chain_hash(prev_chain_hash: str, record_digest: str, sequence_index: int) -> str:
    """Compute cryptographic link hash binding record order into an append-only ledger."""
    material = f"{sequence_index}:{prev_chain_hash}:{record_digest}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _merkle_leaf_hash(hex_digest: str) -> bytes:
    """Domain-separated Merkle leaf hash (0x00 || digest) preventing second-preimage attacks."""
    return hashlib.sha256(b"\x00" + hex_digest.encode("ascii")).digest()


def _merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Domain-separated Merkle internal node hash (0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleProofStep(BaseModel):
    """One sibling hash step along a binary Merkle inclusion path."""

    model_config = ConfigDict(frozen=True)

    position: Literal["left", "right"]
    sibling_hash: str


class MerkleInclusionProof(BaseModel):
    """Cryptographic proof binding an evidence record's digest to the store Merkle root."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    leaf_index: int
    leaf_digest: str
    leaf_hash: str
    merkle_root: str
    steps: tuple[MerkleProofStep, ...] = Field(default_factory=tuple)


def verify_inclusion_proof(proof: MerkleInclusionProof) -> bool:
    """Verify a Merkle inclusion proof in O(log n) SHA-256 operations."""
    expected_leaf = _merkle_leaf_hash(proof.leaf_digest).hex()
    if not hmac.compare_digest(expected_leaf, proof.leaf_hash):
        return False
    current = bytes.fromhex(proof.leaf_hash)
    for step in proof.steps:
        sibling = bytes.fromhex(step.sibling_hash)
        if step.position == "left":
            current = _merkle_node_hash(sibling, current)
        else:
            current = _merkle_node_hash(current, sibling)
    return hmac.compare_digest(current.hex(), proof.merkle_root)


class LedgerAuditReport(BaseModel):
    """Full cryptographic audit report over record digests, hash chain, and Merkle root."""

    model_config = ConfigDict(frozen=True)

    record_count: int
    committed_merkle_root: str
    recomputed_merkle_root: str
    merkle_root_valid: bool
    chain_valid: bool
    tampered_evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    broken_chain_indices: tuple[int, ...] = Field(default_factory=tuple)

    @computed_field
    @property
    def ledger_intact(self) -> bool:
        return (
            self.merkle_root_valid
            and self.chain_valid
            and not self.tampered_evidence_ids
            and not self.broken_chain_indices
        )


class EvidenceRecord(BaseModel):
    """Immutable stored evidence record with cryptographic provenance and chain link."""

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
    sequence_index: int = 0
    prev_chain_hash: str = _GENESIS_CHAIN_HASH
    chain_hash: str = ""


class EvidenceStore:
    """Append-only, Merkle-authenticated Evidence Store preserving raw telemetry provenance."""

    def __init__(self) -> None:
        self._records: dict[str, EvidenceRecord] = {}
        self._order: list[str] = []
        self._committed_merkle_root: str = _GENESIS_CHAIN_HASH

    def __len__(self) -> int:
        return len(self._records)

    def __contains__(self, evidence_id: str) -> bool:
        return evidence_id in self._records

    @staticmethod
    def _build_merkle_levels(hex_digests: list[str]) -> list[list[bytes]]:
        if not hex_digests:
            return []
        level = [_merkle_leaf_hash(d) for d in hex_digests]
        levels: list[list[bytes]] = [level]
        while len(level) > 1:
            next_level: list[bytes] = []
            for idx in range(0, len(level), 2):
                left = level[idx]
                right = level[idx + 1] if idx + 1 < len(level) else left
                next_level.append(_merkle_node_hash(left, right))
            level = next_level
            levels.append(level)
        return levels

    def _compute_live_record_digest(self, record: EvidenceRecord) -> str:
        return compute_evidence_digest(
            record.evidence_id,
            record.source,
            record.timestamp,
            record.f_det,
            record.f_adv,
            record.raw_payload,
        )

    def merkle_root(self, *, recompute_from_payloads: bool = False) -> str:
        """Compute current Merkle root across all stored records in ingestion order."""
        if not self._order:
            return _GENESIS_CHAIN_HASH
        if recompute_from_payloads:
            digests = [self._compute_live_record_digest(self._records[eid]) for eid in self._order]
        else:
            digests = [self._records[eid].sha256_digest for eid in self._order]
        levels = self._build_merkle_levels(digests)
        return levels[-1][0].hex()

    @property
    def committed_merkle_root(self) -> str:
        return self._committed_merkle_root

    def ingest(self, stratified: StratifiedLog) -> EvidenceRecord:
        """Persist a stratified log entry into the append-only Merkle-chained Evidence Store."""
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
        seq_idx = len(self._order)
        prev_hash = (
            self._records[self._order[-1]].chain_hash
            if self._order
            else _GENESIS_CHAIN_HASH
        )
        chain_hash = compute_chain_hash(prev_hash, digest, seq_idx)

        record = EvidenceRecord(
            evidence_id=stratified.evidence_id,
            source=stratified.source,
            timestamp=stratified.timestamp,
            f_det=deepcopy(stratified.f_det),
            f_adv=deepcopy(stratified.f_adv),
            raw_payload=deepcopy(stratified.raw_payload),
            sha256_digest=digest,
            sequence_index=seq_idx,
            prev_chain_hash=prev_hash,
            chain_hash=chain_hash,
        )
        self._records[stratified.evidence_id] = record
        self._order.append(stratified.evidence_id)
        self._committed_merkle_root = self.merkle_root(recompute_from_payloads=False)
        return record.model_copy(deep=True)

    def ingest_batch(self, items: Iterable[StratifiedLog]) -> list[EvidenceRecord]:
        """Ingest an ordered batch of stratified logs."""
        return [self.ingest(item) for item in items]

    def verify_hash(self, evidence_id: str) -> bool:
        """Verify record existence and SHA-256 integrity without raising."""
        record = self._records.get(evidence_id)
        if record is None:
            return False
        expected = self._compute_live_record_digest(record)
        return hmac.compare_digest(record.sha256_digest, expected)

    def verify_chain(self) -> bool:
        """Verify full hash-chain continuity across every record in ingestion order."""
        return self.audit_ledger().ledger_intact

    def get_inclusion_proof(self, evidence_id: str) -> MerkleInclusionProof:
        """Construct an O(log n) Merkle inclusion proof for the given evidence_id."""
        if evidence_id not in self._records:
            raise EvidenceIntegrityError(f"Unknown evidence_id: {evidence_id!r}")
        if not self.verify_hash(evidence_id):
            raise EvidenceTamperError(
                f"Cannot generate Merkle proof for tampered record {evidence_id!r}."
            )
        digests = [self._records[eid].sha256_digest for eid in self._order]
        levels = self._build_merkle_levels(digests)
        leaf_index = self._order.index(evidence_id)

        steps: list[MerkleProofStep] = []
        idx = leaf_index
        for level in levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if idx + 1 < len(level) else idx
                steps.append(MerkleProofStep(position="right", sibling_hash=level[sib_idx].hex()))
            else:
                steps.append(MerkleProofStep(position="left", sibling_hash=level[idx - 1].hex()))
            idx //= 2

        return MerkleInclusionProof(
            evidence_id=evidence_id,
            leaf_index=leaf_index,
            leaf_digest=digests[leaf_index],
            leaf_hash=levels[0][leaf_index].hex(),
            merkle_root=levels[-1][0].hex(),
            steps=tuple(steps),
        )

    def audit_ledger(self) -> LedgerAuditReport:
        """Audit all records, hash-chain links, and Merkle root against live payloads."""
        tampered: list[str] = []
        broken_indices: list[int] = []
        prev_hash = _GENESIS_CHAIN_HASH

        for seq_idx, eid in enumerate(self._order):
            rec = self._records[eid]
            live_digest = self._compute_live_record_digest(rec)
            if not hmac.compare_digest(rec.sha256_digest, live_digest):
                tampered.append(eid)

            expected_chain = compute_chain_hash(prev_hash, live_digest, seq_idx)
            if (
                rec.sequence_index != seq_idx
                or not hmac.compare_digest(rec.prev_chain_hash, prev_hash)
                or (rec.chain_hash and not hmac.compare_digest(rec.chain_hash, expected_chain))
            ):
                broken_indices.append(seq_idx)
            prev_hash = rec.chain_hash or expected_chain

        recomputed_root = self.merkle_root(recompute_from_payloads=True)
        merkle_valid = (
            hmac.compare_digest(recomputed_root, self._committed_merkle_root)
            if self._order
            else True
        )
        return LedgerAuditReport(
            record_count=len(self._order),
            committed_merkle_root=self._committed_merkle_root,
            recomputed_merkle_root=recomputed_root,
            merkle_root_valid=merkle_valid,
            chain_valid=len(broken_indices) == 0,
            tampered_evidence_ids=tuple(tampered),
            broken_chain_indices=tuple(broken_indices),
        )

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
        """Reload an EvidenceStore from JSONL and verify all SHA-256 & chain digests."""
        store = cls()
        prev_hash = _GENESIS_CHAIN_HASH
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
                seq_idx = len(store._order)
                expected_chain = compute_chain_hash(prev_hash, expected, seq_idx)
                if rec.chain_hash and not hmac.compare_digest(rec.chain_hash, expected_chain):
                    raise EvidenceTamperError(
                        f"Hash-chain discontinuity detected at sequence {seq_idx} ({rec.evidence_id!r})."
                    )
                if not rec.chain_hash:
                    rec = rec.model_copy(
                        update={
                            "sequence_index": seq_idx,
                            "prev_chain_hash": prev_hash,
                            "chain_hash": expected_chain,
                        }
                    )
                store._records[rec.evidence_id] = rec
                store._order.append(rec.evidence_id)
                prev_hash = rec.chain_hash
        store._committed_merkle_root = store.merkle_root(recompute_from_payloads=False)
        return store
