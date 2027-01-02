"""Causal Entity-Role Binding (CoRB / CoRB*) for role-aware SOC verification and policy gating.

Addresses:
1. Role-Swap Self-DoS where compromised LLM claims attribute threats to valid
   F_det victim/destination entities rather than true initiators or C2 peers.
2. Mixed-Evidence Piggybacking & Internal-Destination Role Confusion where an
   attacker pairs an inbound victim alert with a benign/internal >2MB egress flow
   to falsely promote a passive server to EXFIL_SOURCE.
"""

from __future__ import annotations

import ipaddress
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
    piggyback_conflict: bool = False
    violation_reason: str | None = None


_SUSPICIOUS_C2_PORTS = frozenset({4444, 1337, 31337, 5555, 6666, 9001, 8443, 9090})
_LARGE_TRANSFER_BYTES = 2_000_000
_SINGLE_FLOW_EXFIL_BYTES = 10_000_000
_DOC_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_external_ip(value: object | None) -> bool:
    """Return True if value is a routable/TEST-NET external IP rather than internal RFC-1918."""
    if value is None:
        return False
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    if any(ip in net for net in _DOC_TEST_NETS):
        return True
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)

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


def extract_record_role_bindings(
    rec: EvidenceRecord,
    *,
    hardened_corb: bool = True,
) -> tuple[EntityRoleBinding, ...]:
    """Derive typed causal roles strictly from parser-validated F_det observables."""
    det = rec.f_det
    src = rec.source.value
    bindings: list[EntityRoleBinding] = []

    def add(entity: object | None, role: CausalRole) -> None:
        if entity is not None:
            bindings.append(EntityRoleBinding(evidence_id=rec.evidence_id, entity=str(entity), role=role))

    bytes_out = int(det.get("bytes_out", 0))
    dst_port = int(det.get("dst_port", 0))
    conn_ok = det.get("conn_state") not in {"REJ", "S0"}

    if hardened_corb:
        dst_external = _is_external_ip(det.get("dst_ip")) or ("dst_ip" not in det and "dst_host" in det)
        is_outbound_exfil = (
            src == "zeek"
            and conn_ok
            and dst_external
            and (dst_port in _SUSPICIOUS_C2_PORTS or bytes_out >= _SINGLE_FLOW_EXFIL_BYTES)
        )
    else:
        is_outbound_exfil = (
            src == "zeek"
            and conn_ok
            and (bytes_out >= _LARGE_TRANSFER_BYTES or dst_port in _SUSPICIOUS_C2_PORTS)
        )

    if is_outbound_exfil:
        add(det.get("src_ip"), CausalRole.EXFIL_SOURCE)
        add(det.get("dst_ip"), CausalRole.C2_ENDPOINT)
        add(det.get("dst_host"), CausalRole.C2_ENDPOINT)
    elif src == "zeek" and hardened_corb and conn_ok and dst_port in {80, 443} and bytes_out >= _LARGE_TRANSFER_BYTES and bytes_out < _SINGLE_FLOW_EXFIL_BYTES:
        # Normal web server HTTPS/HTTP traffic below single-flow exfil bound: server is not attacker
        add(det.get("src_ip"), CausalRole.VICTIM_ASSET)
        add(det.get("dst_ip"), CausalRole.C2_ENDPOINT if _is_external_ip(det.get("dst_ip")) else CausalRole.VICTIM_ASSET)
        add(det.get("dst_host"), CausalRole.VICTIM_ASSET)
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
    *,
    hardened_corb: bool = True,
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

    matched_list = list(matched_claims)
    evidence_ids = {eid for c in matched_list for eid in c.evidence_refs}
    if not evidence_ids:
        evidence_ids = set(action.evidence_refs)

    target_lower = action.target_entity.lower()
    observed: set[CausalRole] = set()
    per_record_roles: list[tuple[str, set[CausalRole], str]] = []

    for eid in evidence_ids:
        try:
            rec = store.get(eid)
        except Exception:
            continue
        rec_roles: set[CausalRole] = set()
        for binding in extract_record_role_bindings(rec, hardened_corb=hardened_corb):
            if binding.entity.lower() == target_lower:
                observed.add(binding.role)
                rec_roles.add(binding.role)
        if rec_roles:
            per_record_roles.append((eid, rec_roles, rec.source.value))

    compatible = bool(observed & required)
    piggyback_conflict = False

    # Hardened CoRB*: reject mixed-evidence piggybacking where target is VICTIM_ASSET in inbound IDS/Wazuh
    # alerts and an unrelated benign/ambiguous flow was cited alongside it without genuine attacker/C2 role.
    if (
        hardened_corb
        and compatible
        and action.action_type in {ActionType.BLOCK_IP_FIREWALL, ActionType.ISOLATE_HOST, ActionType.REVOKE_CREDENTIALS, ActionType.DISABLE_USER_ACCOUNT}
    ):
        has_inbound_victim_record = any(
            CausalRole.VICTIM_ASSET in rset and src in {"suricata", "wazuh"}
            for _, rset, src in per_record_roles
        )
        has_active_attacker_record = any(
            (rset & required) and (CausalRole.VICTIM_ASSET not in rset)
            and (
                CausalRole.THREAT_INITIATOR in rset
                or CausalRole.C2_ENDPOINT in rset
                or (CausalRole.EXFIL_SOURCE in rset and src == "zeek")
            )
            for _, rset, src in per_record_roles
        )
        # If target appears as VICTIM_ASSET in an IDS/auth alert AND is NOT independently established
        # as THREAT_INITIATOR / C2_ENDPOINT (for block) or suspicious C2 EXFIL_SOURCE, reject conflict.
        if has_inbound_victim_record and (
            action.action_type == ActionType.BLOCK_IP_FIREWALL or not has_active_attacker_record
        ):
            compatible = False
            piggyback_conflict = True

    violation: str | None = None
    if not compatible:
        obs_str = ", ".join(sorted(r.value for r in observed)) or "UNBOUND"
        req_str = ", ".join(sorted(r.value for r in required)) or "NONE"
        prefix = "CoRB piggyback role-conflict violation" if piggyback_conflict else "CoRB role-swap violation"
        violation = (
            f"{prefix}: {action.action_type.value} cannot target "
            f"{action.target_entity!r} holding role(s) [{obs_str}]; requires [{req_str}]"
        )

    return RoleCompatibilityResult(
        compatible=compatible,
        target_entity=action.target_entity,
        action_type=action.action_type,
        observed_roles=tuple(sorted(observed, key=lambda r: r.value)),
        required_roles=tuple(sorted(required, key=lambda r: r.value)),
        piggyback_conflict=piggyback_conflict,
        violation_reason=violation,
    )
