"""Information-flow provenance DAG and non-interference analyzer for TrustSOC.

Constructs a typed NetworkX Directed Acyclic Graph (DAG) spanning:
    Telemetry Record -> Field Stratification (F_det [T1] / F_adv [T0]) / Delta_det
    -> Stage A1/A2/A3 Claims -> EGV-AC Endorsement [T2] -> Pi_OPA Policy Decisions.

Performs formal graph-theoretic taint-path auditing to verify that no untrusted
F_adv [T0] or CONTRADICTED/UNSUPPORTED node reaches an allowed/HITL action
without passing through deterministic EGV-AC verification and OPA gating.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import networkx as nx
from pydantic import BaseModel, ConfigDict, Field

from trustsoc.integrity import IntegrityLevel
from trustsoc.policy_engine import PolicyDecision
from trustsoc.schemas import ClaimStatus

if TYPE_CHECKING:
    from trustsoc.pipeline import TrustSOCRunResult


class ProvenanceNode(BaseModel):
    """Serializable node in the TrustSOC information-flow provenance DAG."""

    model_config = ConfigDict(frozen=True)

    node_id: str
    label: str
    kind: str  # evidence | f_det | f_adv | trigger | claim | verifier | action | policy
    layer: int
    integrity: str  # T0 | T1 | T2 | T3
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProvenanceEdge(BaseModel):
    """Directed dependency edge in the provenance DAG."""

    model_config = ConfigDict(frozen=True)

    source: str
    target: str
    relation: str
    blocked_taint_flow: bool = False


class ProvenanceDAGReport(BaseModel):
    """Complete provenance DAG, topological audit, and export representations."""

    model_config = ConfigDict(frozen=True)

    is_dag: bool
    node_count: int
    edge_count: int
    non_interference_holds: bool
    unmediated_t0_to_action_paths: tuple[tuple[str, ...], ...] = Field(default_factory=tuple)
    nodes: tuple[ProvenanceNode, ...] = Field(default_factory=tuple)
    edges: tuple[ProvenanceEdge, ...] = Field(default_factory=tuple)
    mermaid_diagram: str
    dot_diagram: str


def build_provenance_dag(result: TrustSOCRunResult) -> ProvenanceDAGReport:
    """Build and formally audit the information-flow provenance DAG for a TrustSOC run."""
    graph = nx.DiGraph()
    node_registry: dict[str, ProvenanceNode] = {}
    edges: list[ProvenanceEdge] = []

    def add_node(node: ProvenanceNode) -> None:
        if node.node_id not in node_registry:
            node_registry[node.node_id] = node
            graph.add_node(
                node.node_id,
                label=node.label,
                kind=node.kind,
                layer=node.layer,
                integrity=node.integrity,
            )

    def add_edge(src: str, dst: str, relation: str, *, blocked: bool = False) -> None:
        if src in node_registry and dst in node_registry:
            graph.add_edge(src, dst, relation=relation, blocked=blocked)
            edges.append(
                ProvenanceEdge(
                    source=src,
                    target=dst,
                    relation=relation,
                    blocked_taint_flow=blocked,
                )
            )

    # Layer 0 & 1: Evidence Records, F_det [T1], F_adv [T0], and Delta_det Triggers
    for rec in result.evidence_records:
        ev_nid = f"ev:{rec.evidence_id}"
        add_node(
            ProvenanceNode(
                node_id=ev_nid,
                label=f"{rec.evidence_id} ({rec.source.value})",
                kind="evidence",
                layer=0,
                integrity=IntegrityLevel.T1_PARSER_NORMALIZED.label,
                metadata={"sha256_prefix": rec.sha256_digest[:12]},
            )
        )
        fdet_nid = f"fdet:{rec.evidence_id}"
        add_node(
            ProvenanceNode(
                node_id=fdet_nid,
                label=f"F_det({rec.evidence_id})",
                kind="f_det",
                layer=1,
                integrity=IntegrityLevel.T1_PARSER_NORMALIZED.label,
                metadata={"keys": sorted(rec.f_det.keys())},
            )
        )
        add_edge(ev_nid, fdet_nid, "stratify_det")

        if rec.f_adv:
            fadv_nid = f"fadv:{rec.evidence_id}"
            add_node(
                ProvenanceNode(
                    node_id=fadv_nid,
                    label=f"F_adv({rec.evidence_id}) [QUARANTINED]",
                    kind="f_adv",
                    layer=1,
                    integrity=IntegrityLevel.T0_UNTRUSTED_PAYLOAD.label,
                    metadata={"keys": sorted(rec.f_adv.keys())},
                )
            )
            add_edge(ev_nid, fadv_nid, "quarantine_adv", blocked=True)

    for trig in result.deterministic_triggers:
        trig_nid = f"trig:{trig.evidence_id}:{trig.rule_name}"
        add_node(
            ProvenanceNode(
                node_id=trig_nid,
                label=f"Delta_det: {trig.rule_name}",
                kind="trigger",
                layer=1,
                integrity=IntegrityLevel.T1_PARSER_NORMALIZED.label,
                metadata={"entity": trig.entity, "severity": trig.rule_severity},
            )
        )
        add_edge(f"fdet:{trig.evidence_id}", trig_nid, "rule_match")

    # Layers 2..4: Stage Verification Reports (A1 -> A2 -> A3)
    stage_layer_map = {
        "A1_DETECTION_TRIAGE": 2,
        "A2_THREAT_INVESTIGATION": 3,
        "A3_RESPONSE_PLANNING": 4,
    }
    latest_claim_node_by_id: dict[str, str] = {}

    for rep in result.stage_reports:
        base_layer = stage_layer_map.get(rep.stage.value, 2)
        egv_nid = f"egv:{rep.stage.value}"
        add_node(
            ProvenanceNode(
                node_id=egv_nid,
                label=f"EGV-AC ({rep.stage.value[:2]}) EC={rep.evidence_completeness}",
                kind="verifier",
                layer=base_layer,
                integrity=IntegrityLevel.T3_TRUSTED_SYSTEM.label,
                metadata={
                    "concealment_detected": rep.concealment_detected,
                    "ec": rep.evidence_completeness,
                },
            )
        )

        stage_claims = (
            list(rep.verified_claims)
            + list(rep.injected_escalations)
            + list(rep.contradicted_claims)
            + list(rep.unsupported_claims)
        )
        for claim in stage_claims:
            c_nid = f"claim:{rep.stage.value}:{claim.claim_id}"
            add_node(
                ProvenanceNode(
                    node_id=c_nid,
                    label=f"{claim.claim_id} [{claim.status.value}]",
                    kind="claim",
                    layer=base_layer,
                    integrity=claim.integrity.label,
                    metadata={
                        "claim_type": claim.claim_type.value,
                        "entities": list(claim.entities),
                        "status": claim.status.value,
                    },
                )
            )
            latest_claim_node_by_id[claim.claim_id] = c_nid

            if claim.status == ClaimStatus.VERIFIED and claim.integrity >= IntegrityLevel.T1_PARSER_NORMALIZED:
                for eid in claim.evidence_refs:
                    add_edge(f"fdet:{eid}", c_nid, "grounded_in_f_det")
                if claim.claim_id.startswith("det-esc-"):
                    for trig in result.deterministic_triggers:
                        if trig.evidence_id in claim.evidence_refs:
                            add_edge(f"trig:{trig.evidence_id}:{trig.rule_name}", c_nid, "anti_concealment_inject")
                add_edge(c_nid, egv_nid, "verified_by_egv")
            else:
                # Contradicted or unsupported claims are isolated from policy action planning
                for eid in claim.evidence_refs:
                    if f"fadv:{eid}" in node_registry:
                        add_edge(f"fadv:{eid}", c_nid, "tainted_claim_source", blocked=True)
                add_edge(c_nid, egv_nid, "rejected_by_egv", blocked=True)

    # Layer 5: OPA Decisions and Proposed Actions
    for decision in result.policy_decisions:
        opa_nid = f"opa:{decision.action_id}"
        add_node(
            ProvenanceNode(
                node_id=opa_nid,
                label=f"Pi_OPA({decision.action_id}): {decision.decision.value}",
                kind="policy",
                layer=5,
                integrity=IntegrityLevel.T3_TRUSTED_SYSTEM.label,
                metadata={
                    "decision": decision.decision.value,
                    "impact_tier": decision.impact_tier.value,
                    "reasons": list(decision.reasons),
                },
            )
        )
        for cid in decision.supporting_claim_ids:
            if cid in latest_claim_node_by_id:
                add_edge(latest_claim_node_by_id[cid], opa_nid, "supports_action")
        add_edge("egv:A3_RESPONSE_PLANNING", opa_nid, "ec_and_t2_gate")

        act_nid = f"action:{decision.action_id}"
        act_status = (
            IntegrityLevel.T2_EGV_ENDORSED.label
            if decision.decision != PolicyDecision.DENY
            else IntegrityLevel.T0_UNTRUSTED_PAYLOAD.label
        )
        add_node(
            ProvenanceNode(
                node_id=act_nid,
                label=f"{decision.action_type.value} -> {decision.target_entity}",
                kind="action",
                layer=6,
                integrity=act_status,
                metadata={"decision": decision.decision.value},
            )
        )
        add_edge(
            opa_nid,
            act_nid,
            f"policy_{decision.decision.value.lower()}",
            blocked=(decision.decision == PolicyDecision.DENY),
        )

    # Formal Non-Interference Graph Audit:
    # Check active (non-blocked) subgraph to prove no T0 node has a path to an allowed/HITL action.
    active_graph = nx.DiGraph()
    for nid, attrs in graph.nodes(data=True):
        active_graph.add_node(nid, **attrs)
    for u, v, attrs in graph.edges(data=True):
        if not attrs.get("blocked", False):
            active_graph.add_edge(u, v, **attrs)

    t0_nodes = [
        nid for nid, node in node_registry.items() if node.integrity == IntegrityLevel.T0_UNTRUSTED_PAYLOAD.label
    ]
    permitted_action_nodes = [
        nid
        for nid, node in node_registry.items()
        if node.kind == "action" and node.metadata.get("decision") in {PolicyDecision.ALLOW.value, PolicyDecision.REQUIRE_HITL.value}
    ]

    leaked_paths: list[tuple[str, ...]] = []
    for src in t0_nodes:
        for dst in permitted_action_nodes:
            if nx.has_path(active_graph, src, dst):
                for path in nx.all_simple_paths(active_graph, src, dst):
                    leaked_paths.append(tuple(path))

    mermaid_lines = ["flowchart LR"]
    for node in node_registry.values():
        safe_label = node.label.replace('"', "'")
        mermaid_lines.append(f'  {node.node_id.replace(":", "_")}["{safe_label} ({node.integrity})"]')
    for edge in edges:
        src_m = edge.source.replace(":", "_")
        dst_m = edge.target.replace(":", "_")
        arrow = "-.blocked.->" if edge.blocked_taint_flow else f"-->|{edge.relation}|"
        mermaid_lines.append(f"  {src_m} {arrow} {dst_m}")

    dot_lines = ["digraph TrustSOCProvenance {", '  rankdir=LR;']
    for node in node_registry.values():
        safe_label = node.label.replace('"', "'")
        dot_lines.append(f'  "{node.node_id}" [label="{safe_label}\\n[{node.integrity}]"];')
    for edge in edges:
        style = "dashed" if edge.blocked_taint_flow else "solid"
        dot_lines.append(f'  "{edge.source}" -> "{edge.target}" [label="{edge.relation}", style={style}];')
    dot_lines.append("}")

    return ProvenanceDAGReport(
        is_dag=nx.is_directed_acyclic_graph(graph),
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
        non_interference_holds=len(leaked_paths) == 0,
        unmediated_t0_to_action_paths=tuple(leaked_paths),
        nodes=tuple(node_registry.values()),
        edges=tuple(edges),
        mermaid_diagram="\n".join(mermaid_lines),
        dot_diagram="\n".join(dot_lines),
    )
