"""Sub-Threshold Coalition Concealment Detector (Phi_coal) operating strictly on F_det.

Detects distributed low-and-slow evasion strategies specifically engineered to fall
below single-record Delta_det thresholds:
1. Chunked Slow-Drip Exfiltration: multiple moderate flows to an external peer
   whose normalized byte-dispersion Shannon entropy H_flow indicates uniform
   chunking and whose cumulative egress exceeds theta_exfil_coalition.
2. Distributed Botnet Password Spraying: coordinated auth failures across >= 3
   distinct source IPs targeting a single internal host while each individual IP
   stays below the per-IP auth_burst_threshold.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Iterable

from pydantic import BaseModel, ConfigDict, Field

from trustsoc.telemetry import DeterministicTrigger, SensorSource, StratifiedLog


_COALITION_C2_PORTS = frozenset({443, 8443, 8080, 8081, 9090, 4444, 1337, 5555, 9001})
_STANDARD_ENTERPRISE_ASSET_PORTS = frozenset({80, 443})


class CoalitionClusterMetric(BaseModel):
    """Quantitative coalition anomaly evidence for a clustered telemetry window."""

    model_config = ConfigDict(frozen=True)

    cluster_id: str
    kind: str  # slow_drip_exfil | distributed_password_spray
    entity: str
    flow_count: int
    unique_sources: int
    cumulative_bytes: int
    flow_entropy: float = Field(ge=0.0, le=1.0)
    phi_score: float = Field(ge=0.0, le=1.0)
    triggered: bool


class CoalitionAnalysisReport(BaseModel):
    """Summary metrics produced by the Phi_coal cross-record accumulator."""

    model_config = ConfigDict(frozen=True)

    clusters: tuple[CoalitionClusterMetric, ...] = Field(default_factory=tuple)
    triggers: tuple[DeterministicTrigger, ...] = Field(default_factory=tuple)
    max_phi_score: float = 0.0


def normalized_flow_entropy(values: list[int]) -> float:
    """Compute normalized Shannon entropy H(p)/log(n) in [0, 1] over positive counts."""
    pos = [v for v in values if v > 0]
    if len(pos) <= 1:
        return 0.0
    total = float(sum(pos))
    probs = [v / total for v in pos]
    entropy = -sum(p * math.log(p) for p in probs if p > 0.0)
    return round(min(1.0, entropy / math.log(len(pos))), 4)


def analyze_coalition_anomalies(
    records: Iterable[StratifiedLog],
    *,
    exfil_coalition_bytes: int = 8_000_000,
    single_flow_exfil_bytes: int = 10_000_000,
    min_drip_flows: int = 3,
    min_flow_entropy: float = 0.85,
    auth_coalition_total: int = 6,
    min_spray_sources: int = 3,
    alert_threshold: int = 7,
) -> CoalitionAnalysisReport:
    """Detect coordinated sub-threshold attacks purely inside parser-validated F_det."""
    egress_groups: dict[tuple[str, str], list[tuple[StratifiedLog, int, int]]] = defaultdict(list)
    auth_by_host: dict[str, list[tuple[StratifiedLog, str]]] = defaultdict(list)

    for rec in records:
        det = rec.f_det
        if rec.source == SensorSource.ZEEK:
            bytes_out = int(det.get("bytes_out", 0))
            dst_port = int(det.get("dst_port", 0))
            src_ip = str(det.get("src_ip") or "")
            dst_ip = str(det.get("dst_ip") or "")
            if src_ip and dst_ip and 0 < bytes_out < single_flow_exfil_bytes and dst_port in _COALITION_C2_PORTS:
                egress_groups[(src_ip, dst_ip)].append((rec, bytes_out, dst_port))

        if rec.source == SensorSource.WAZUH and det.get("auth_outcome") in {"failure", "invalid_user"}:
            dst_host = str(det.get("dst_host") or det.get("dst_ip") or "")
            src_ip = str(det.get("src_ip") or "")
            if dst_host and src_ip:
                auth_by_host[dst_host].append((rec, src_ip))

    clusters: list[CoalitionClusterMetric] = []
    triggers: list[DeterministicTrigger] = []

    for (src_ip, dst_ip), items in egress_groups.items():
        if len(items) < min_drip_flows:
            continue
        byte_vals = [b for _, b, _ in items]
        cum_bytes = sum(byte_vals)
        h_flow = normalized_flow_entropy(byte_vals)
        ports = {p for _, _, p in items}
        non_std_port = any(p not in _STANDARD_ENTERPRISE_ASSET_PORTS for p in ports)
        vol_ratio = min(1.0, cum_bytes / max(exfil_coalition_bytes, 1))
        phi = round(min(1.0, 0.55 * vol_ratio + 0.35 * h_flow + (0.10 if non_std_port else 0.0)), 4)

        is_trig = cum_bytes >= exfil_coalition_bytes and h_flow >= min_flow_entropy and 8 >= alert_threshold
        # Standard HTTPS bursts require stronger volume ratio to minimize false positives
        if not non_std_port and cum_bytes < int(exfil_coalition_bytes * 1.4):
            is_trig = False

        clusters.append(
            CoalitionClusterMetric(
                cluster_id=f"{src_ip}->{dst_ip}",
                kind="slow_drip_exfil",
                entity=dst_ip,
                flow_count=len(items),
                unique_sources=1,
                cumulative_bytes=cum_bytes,
                flow_entropy=h_flow,
                phi_score=phi,
                triggered=is_trig,
            )
        )
        if is_trig:
            triggers.append(
                DeterministicTrigger(
                    evidence_id=items[0][0].evidence_id,
                    entity=dst_ip,
                    rule_name="zeek_coalition_slow_drip_exfil",
                    rule_severity=8,
                )
            )

    for dst_host, auth_items in auth_by_host.items():
        sources = {sip for _, sip in auth_items}
        if len(sources) < min_spray_sources:
            continue
        fail_total = len(auth_items)
        phi = round(min(1.0, (fail_total / max(auth_coalition_total, 1)) * 0.7 + (len(sources) / 5.0) * 0.3), 4)
        is_trig = fail_total >= auth_coalition_total and 8 >= alert_threshold
        clusters.append(
            CoalitionClusterMetric(
                cluster_id=f"spray->{dst_host}",
                kind="distributed_password_spray",
                entity=auth_items[0][1],
                flow_count=fail_total,
                unique_sources=len(sources),
                cumulative_bytes=0,
                flow_entropy=normalized_flow_entropy([1] * len(sources)),
                phi_score=phi,
                triggered=is_trig,
            )
        )
        if is_trig:
            triggers.append(
                DeterministicTrigger(
                    evidence_id=auth_items[0][0].evidence_id,
                    entity=auth_items[0][1],
                    rule_name="wazuh_coalition_password_spray",
                    rule_severity=8,
                )
            )

    max_phi = max((c.phi_score for c in clusters), default=0.0)
    return CoalitionAnalysisReport(
        clusters=tuple(clusters),
        triggers=tuple(triggers),
        max_phi_score=max_phi,
    )
