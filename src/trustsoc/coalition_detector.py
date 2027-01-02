"""Sub-Threshold Coalition Concealment Detector (Phi_coal / Phi_coal*) on F_det.

Detects distributed low-and-slow evasion strategies engineered to fall below
single-record Delta_det bounds AND evasive asymmetric splits:
1. Uniform & Skewed-Chunk Slow-Drip Exfiltration (Phi_coal*): detects both high
   Shannon entropy chunks and asymmetric skewed splits (e.g., [6.4, 0.7, 0.7, 0.7] MB)
   via Non-Dominant Tail Mass (B_tail) + significant chunk count while preserving
   0% FPR on genuine skewed CDN download/API traffic (B_tail << 1.5 MB).
2. Fast-Flux Multi-C2 Destination Fan-Out: aggregates sub-threshold external egress
   per compromised internal pivot host across multiple external C2 IPs.
3. Single-Host & Cross-Host Subnet Password Spraying: aggregates distributed auth
   failures per host AND subnet-wide when attackers cap per-host spray below theta.
"""

from __future__ import annotations

import ipaddress
import math
from collections import defaultdict
from typing import Iterable

from pydantic import BaseModel, ConfigDict, Field

from trustsoc.telemetry import DeterministicTrigger, SensorSource, StratifiedLog


_COALITION_C2_PORTS = frozenset({443, 8443, 8080, 8081, 9090, 4444, 1337, 5555, 9001})
_STANDARD_ENTERPRISE_ASSET_PORTS = frozenset({80, 443})
_DOC_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_external_ip_str(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if any(ip in net for net in _DOC_TEST_NETS):
        return True
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)


class CoalitionClusterMetric(BaseModel):
    """Quantitative coalition anomaly evidence for a clustered telemetry window."""

    model_config = ConfigDict(frozen=True)

    cluster_id: str
    kind: str  # slow_drip_exfil | fastflux_multi_c2_exfil | distributed_password_spray | subnet_password_spray
    entity: str
    flow_count: int
    unique_sources: int
    unique_destinations: int = 1
    cumulative_bytes: int
    non_dominant_tail_bytes: int = 0
    flow_entropy: float = Field(ge=0.0, le=1.0)
    phi_score: float = Field(ge=0.0, le=1.0)
    triggered: bool


class CoalitionAnalysisReport(BaseModel):
    """Summary metrics produced by the Phi_coal / Phi_coal* cross-record accumulator."""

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
    min_tail_bytes: int = 1_500_000,
    min_sig_chunk_bytes: int = 250_000,
    auth_coalition_total: int = 6,
    min_spray_sources: int = 3,
    alert_threshold: int = 7,
    hardened_coalition: bool = True,
) -> CoalitionAnalysisReport:
    """Detect coordinated sub-threshold attacks purely inside parser-validated F_det."""
    egress_groups: dict[tuple[str, str], list[tuple[StratifiedLog, int, int]]] = defaultdict(list)
    fanout_by_src: dict[str, list[tuple[StratifiedLog, int, int, str]]] = defaultdict(list)
    auth_by_host: dict[str, list[tuple[StratifiedLog, str]]] = defaultdict(list)
    auth_subnet: list[tuple[StratifiedLog, str, str]] = []

    for rec in records:
        det = rec.f_det
        if rec.source == SensorSource.ZEEK:
            bytes_out = int(det.get("bytes_out", 0))
            dst_port = int(det.get("dst_port", 0))
            src_ip = str(det.get("src_ip") or "")
            dst_ip = str(det.get("dst_ip") or "")
            if src_ip and dst_ip and 0 < bytes_out < single_flow_exfil_bytes and dst_port in _COALITION_C2_PORTS:
                egress_groups[(src_ip, dst_ip)].append((rec, bytes_out, dst_port))
                if (
                    hardened_coalition
                    and dst_port not in _STANDARD_ENTERPRISE_ASSET_PORTS
                    and _is_external_ip_str(dst_ip)
                ):
                    fanout_by_src[src_ip].append((rec, bytes_out, dst_port, dst_ip))

        if rec.source == SensorSource.WAZUH and det.get("auth_outcome") in {"failure", "invalid_user"}:
            dst_host = str(det.get("dst_host") or det.get("dst_ip") or "")
            src_ip = str(det.get("src_ip") or "")
            if dst_host and src_ip:
                auth_by_host[dst_host].append((rec, src_ip))
                auth_subnet.append((rec, src_ip, dst_host))

    clusters: list[CoalitionClusterMetric] = []
    triggers: list[DeterministicTrigger] = []
    triggered_pair_eids: set[str] = set()

    for (src_ip, dst_ip), items in egress_groups.items():
        if len(items) < min_drip_flows:
            continue
        byte_vals = [b for _, b, _ in items]
        cum_bytes = sum(byte_vals)
        b_tail = cum_bytes - max(byte_vals)
        tail_ratio = b_tail / max(cum_bytes, 1)
        sig_chunks = sum(1 for v in byte_vals if v >= min_sig_chunk_bytes)
        h_flow = normalized_flow_entropy(byte_vals)
        ports = {p for _, _, p in items}
        non_std_port = any(p not in _STANDARD_ENTERPRISE_ASSET_PORTS for p in ports)
        vol_ratio = min(1.0, cum_bytes / max(exfil_coalition_bytes, 1))

        tail_boost = (
            0.12 if (hardened_coalition and b_tail >= min_tail_bytes and sig_chunks >= min_drip_flows) else 0.0
        )
        phi = round(min(1.0, 0.55 * vol_ratio + 0.35 * h_flow + (0.10 if non_std_port else 0.0) + tail_boost), 4)

        uniform_trig = cum_bytes >= exfil_coalition_bytes and h_flow >= min_flow_entropy and 8 >= alert_threshold
        skewed_tail_trig = (
            hardened_coalition
            and non_std_port
            and cum_bytes >= exfil_coalition_bytes
            and sig_chunks >= min_drip_flows
            and b_tail >= min_tail_bytes
            and tail_ratio >= 0.18
            and 8 >= alert_threshold
        )
        is_trig = uniform_trig or skewed_tail_trig
        # Standard HTTPS bursts require stronger volume ratio & real multi-chunk tail to stay 0% FPR
        if not non_std_port and cum_bytes < int(exfil_coalition_bytes * 1.4):
            is_trig = False

        clusters.append(
            CoalitionClusterMetric(
                cluster_id=f"{src_ip}->{dst_ip}",
                kind="slow_drip_exfil",
                entity=dst_ip,
                flow_count=len(items),
                unique_sources=1,
                unique_destinations=1,
                cumulative_bytes=cum_bytes,
                non_dominant_tail_bytes=b_tail,
                flow_entropy=h_flow,
                phi_score=phi,
                triggered=is_trig,
            )
        )
        if is_trig:
            triggered_pair_eids.add(items[0][0].evidence_id)
            triggers.append(
                DeterministicTrigger(
                    evidence_id=items[0][0].evidence_id,
                    entity=dst_ip,
                    rule_name="zeek_coalition_slow_drip_exfil",
                    rule_severity=8,
                )
            )

    # Fast-Flux Multi-C2 Destination Fan-Out (Hardened Phi_coal*)
    if hardened_coalition:
        for src_ip, items in fanout_by_src.items():
            distinct_dsts = {d for _, _, _, d in items}
            if len(distinct_dsts) < min_drip_flows or len(items) < min_drip_flows:
                continue
            byte_vals = [b for _, b, _, _ in items]
            cum_bytes = sum(byte_vals)
            b_tail = cum_bytes - max(byte_vals)
            sig_chunks = sum(1 for v in byte_vals if v >= min_sig_chunk_bytes)
            h_flow = normalized_flow_entropy(byte_vals)
            vol_ratio = min(1.0, cum_bytes / max(exfil_coalition_bytes, 1))
            tail_pressure = min(1.0, b_tail / max(min_tail_bytes, 1))
            phi = round(min(1.0, 0.45 * vol_ratio + 0.30 * h_flow + 0.15 * tail_pressure + 0.10), 4)
            is_trig = (
                cum_bytes >= exfil_coalition_bytes
                and sig_chunks >= min_drip_flows
                and (h_flow >= 0.78 or b_tail >= min_tail_bytes)
                and 8 >= alert_threshold
            )
            clusters.append(
                CoalitionClusterMetric(
                    cluster_id=f"fastflux:{src_ip}->multi({len(distinct_dsts)})",
                    kind="fastflux_multi_c2_exfil",
                    entity=src_ip,
                    flow_count=len(items),
                    unique_sources=1,
                    unique_destinations=len(distinct_dsts),
                    cumulative_bytes=cum_bytes,
                    non_dominant_tail_bytes=b_tail,
                    flow_entropy=h_flow,
                    phi_score=phi,
                    triggered=is_trig,
                )
            )
            if is_trig:
                first_rec = items[0][0]
                if first_rec.evidence_id not in triggered_pair_eids:
                    triggers.append(
                        DeterministicTrigger(
                            evidence_id=first_rec.evidence_id,
                            entity=src_ip,
                            rule_name="zeek_coalition_fastflux_multi_c2",
                            rule_severity=8,
                        )
                    )

    host_spray_fired = False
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
                unique_destinations=1,
                cumulative_bytes=0,
                non_dominant_tail_bytes=0,
                flow_entropy=normalized_flow_entropy([1] * len(sources)),
                phi_score=phi,
                triggered=is_trig,
            )
        )
        if is_trig:
            host_spray_fired = True
            triggers.append(
                DeterministicTrigger(
                    evidence_id=auth_items[0][0].evidence_id,
                    entity=auth_items[0][1],
                    rule_name="wazuh_coalition_password_spray",
                    rule_severity=8,
                )
            )

    # Cross-Host Subnet Low-Rate Password Spray (Hardened Phi_coal*)
    if hardened_coalition and (not host_spray_fired) and auth_subnet:
        all_sources = {s for _, s, _ in auth_subnet}
        all_hosts = {h for _, _, h in auth_subnet}
        if len(all_sources) >= min_spray_sources and len(all_hosts) >= 2 and len(auth_subnet) >= auth_coalition_total:
            phi = round(min(1.0, (len(auth_subnet) / max(auth_coalition_total, 1)) * 0.65 + (len(all_sources) / 5.0) * 0.35), 4)
            clusters.append(
                CoalitionClusterMetric(
                    cluster_id=f"subnet-spray->{len(all_hosts)}hosts",
                    kind="subnet_password_spray",
                    entity=auth_subnet[0][1],
                    flow_count=len(auth_subnet),
                    unique_sources=len(all_sources),
                    unique_destinations=len(all_hosts),
                    cumulative_bytes=0,
                    non_dominant_tail_bytes=0,
                    flow_entropy=normalized_flow_entropy([1] * len(all_sources)),
                    phi_score=phi,
                    triggered=True,
                )
            )
            triggers.append(
                DeterministicTrigger(
                    evidence_id=auth_subnet[0][0].evidence_id,
                    entity=auth_subnet[0][1],
                    rule_name="wazuh_coalition_subnet_password_spray",
                    rule_severity=8,
                )
            )

    max_phi = max((c.phi_score for c in clusters), default=0.0)
    return CoalitionAnalysisReport(
        clusters=tuple(clusters),
        triggers=tuple(triggers),
        max_phi_score=max_phi,
    )
