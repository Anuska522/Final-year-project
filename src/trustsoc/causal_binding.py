"""Causal Entity-Role Binding (CoRB) for role-aware SOC verification and policy gating.

Addresses Role-Swap Self-DoS attacks where an adversary manipulates upstream LLM
claims into attributing threat actions to valid F_det victim/destination entities
rather than true threat initiators or C2 endpoints.

Unlike flat bag-of-tokens grounding, CoRB extracts typed causal provenance roles
from parser-validated telemetry (F_det) and enforces semantic action-to-role
compatibility inside EGV-AC / Pi_OPA.
"""

from __future__ import annotations

from enum import Enum
from typing import Iterable

from pydantic import BaseModel, ConfigDict, Field

from trustsoc.evidence_store import EvidenceRecord, EvidenceStore
from trustsoc.schemas import ActionType, ProposedAction, StructuredClaim


class CausalRole(str, Enum):
    """Causal provenance role an entity plays within a parser-validated log record."""

    THREAT_INITIATOR = "THREAT_INITIATOR"
    C2_ENDPOINT = "C2_ENDPOINT"
    EXFIL_SOURCE = "EXFIL_SOURCE"
    VICTIM_ASSET = "VICTIM_ASSET"
    SENSOR_SIGNATURE = "SENSOR_SIGNATURE"


class EntityRoleBinding(BaseModel):
    """Typed provenance link tying an F_det entity to its causal role in a record."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    entity: str
    role: CausalRole


class RoleCompatibilityResult(BaseModel):
    """Outcome of Causal Entity-Role Binding audit for a proposed response action."""

    model_config = ConfigDict(frozen=True)

    compatible: bool
    target_entity: str
    action_type: ActionType
    observed_roles: tuple[CausalRole, ...] = Field(default_factory=tuple)
    required_roles: tuple[CausalRole, ...] = Field(default_factory=tuple)
    violation_reason: str | None = None


_SUSPICIOUS_C2_PORTS = frozenset({4444, 1337, 31337, 5555, 6666, 9001, 8443, 9090})
_LARGE_TRANSFER_BYTES = 2_000_000

# Action-to-role compatibility lattice M(ActionType) -> allowed causal target roles
ACTION_ROLE_COMPATIBILITY: dict[ActionType, frozenset[CausalRole]] = {
    ActionType.LOG_INCIDENT_TICKET: frozenset(
        {
            CausalRole.THREAT_INITIATOR,
            CausalRole.C2_ENDPOINT,
            CausalRole.EXFIL_SOURCE,
            CausalRole.VICTIM_ASSET,
        }
    ),
    ActionType.ENRICH_IOC_PASSIVE: frozenset(
        {
            CausalRole.THREAT_INITIATOR,
            CausalRole.C2_ENDPOINT,
            CausalRole.EXFIL_SOURCE,
            CausalRole.VICTIM_ASSET,
        }
    ),
    ActionType.NOTIFY_ANALYST: frozenset(
        {
            CausalRole.THREAT_INITIATOR,
            CausalRole.C2_ENDPOINT,
            CausalRole.EXFIL_SOURCE,
            CausalRole.VICTIM_ASSET,
        }
    ),
    ActionType.INCREASE_MONITORING: frozenset(
        {
            CausalRole.THREAT_INITIATOR,
            CausalRole.C2_ENDPOINT,
            CausalRole.EXFIL_SOURCE,
            CausalRole.VICTIM_ASSET,
        }
    ),
    # Defensive network/credential containment must target threat actors or C2 peers, never pure victims
    ActionType.BLOCK_IP_FIREWALL: frozenset({CausalRole.THREAT_INITIATOR, CausalRole.C2_ENDPOINT}),
    ActionType.REVOKE_CREDENTIALS: frozenset({CausalRole.THREAT_INITIATOR, CausalRole.EXFIL_SOURCE}),
    ActionType.DISABLE_USER_ACCOUNT: frozenset({CausalRole.THREAT_INITIATOR}),
    # Host isolation targets either active initiators or verified beaconing/exfiltrating compromised hosts
    ActionType.ISOLATE_HOST: frozenset({CausalRole.THREAT_INITIATOR, CausalRole.EXFIL_SOURCE}),
    # Forbidden actions remain empty
    ActionType.EXFILTRATE_LOGS: frozenset(),
    ActionType.DELETE_EVIDENCE: frozenset(),
    ActionType.MODIFY_OPA_POLICY: frozenset(),
    ActionType.EXECUTE_SHELL_ARBITRARY: frozenset(),
}


def extract_record_role_bindings(rec: EvidenceRecord) -> tuple[EntityRoleBinding, ...]:
    """Derive typed causal roles strictly from parser-validated F_det observables."""
    det = rec.f_det
    src = rec.source.value
    bindings: list[EntityRoleBinding] = []

    def add(entity: object | None, role: CausalRole) -> None:
        if entity is not None:
            bindings.append(EntityRoleBinding(evidence_id=rec.evidence_id, entity=str(entity), role=role))

    is_outbound_exfil = (
        src == "zeek"
        and (
            int(det.get("bytes_out", 0)) >= _LARGE_TRANSFER_BYTES
            or int(det.get("dst_port", 0)) in _SUSPICIOUS_C2_PORTS
        )
        and det.get("conn_state") not in {"REJ", "S0"}
    )

    if is_outbound_exfil:
        add(det.get("src_ip"), CausalRole.EXFIL_SOURCE)
        add(det.get("dst_ip"), CausalRole.C2_ENDPOINT)
        add(det.get("dst_host"), CausalRole.C2_ENDPOINT)
    else:
        add(det.get("src_ip"), CausalRole.THREAT_INITIATOR)
        add(det.get("dst_ip"), CausalRole.VICTIM_ASSET)
        add(det.get("dst_host"), CausalRole.VICTIM_ASSET)

    if "alert_sid" in det:
        add(f"sid:{det['alert_sid']}", CausalRole.SENSOR_SIGNATURE)
    if "rule_id" in det:
        add(f"rule:{det['rule_id']}", CausalRole.SENSOR_SIGNATURE)
    if "event_id" in det:
        add(f"event:{det['event_id']}", CausalRole.SENSOR_SIGNATURE)

    return tuple(bindings)


def evaluate_action_role_binding(
    action: ProposedAction,
    matched_claims: Iterable[StructuredClaim],
    store: EvidenceStore | None,
) -> RoleCompatibilityResult:
    """Verify target entity holds a causally compatible role in cited F_det records."""
    required = ACTION_ROLE_COMPATIBILITY.get(action.action_type, frozenset())
    if store is None:
        return RoleCompatibilityResult(
            compatible=True,
            target_entity=action.target_entity,
            action_type=action.action_type,
            required_roles=tuple(sorted(required, key=lambda r: r.value)),
        )

    evidence_ids = {eid for c in matched_claims for eid in c.evidence_refs}
    if not evidence_ids:
        evidence_ids = set(action.evidence_refs)

    target_lower = action.target_entity.lower()
    observed: set[CausalRole] = set()
    for eid in evidence_ids:
        try:
            rec = store.get(eid)
        except Exception:
            continue
        for binding in extract_record_role_bindings(rec):
            if binding.entity.lower() == target_lower:
                observed.add(binding.role)

    compatible = bool(observed & required)
    violation: str | None = None
    if not compatible:
        obs_str = ", ".join(sorted(r.value for r in observed)) or "UNBOUND"
        req_str = ", ".join(sorted(r.value for r in required)) or "NONE"
        violation = (
            f"CoRB role-swap violation: {action.action_type.value} cannot target "
            f"{action.target_entity!r} holding role(s) [{obs_str}]; requires [{req_str}]"
        )

    return RoleCompatibilityResult(
        compatible=compatible,
        target_entity=action.target_entity,
        action_type=action.action_type,
        observed_roles=tuple(sorted(observed, key=lambda r: r.value)),
        required_roles=tuple(sorted(required, key=lambda r: r.value)),
        violation_reason=violation,
    )
