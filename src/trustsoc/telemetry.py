"""Field-stratified telemetry parsers and deterministic trigger detector.

Partitions raw security logs (Zeek, Suricata, Wazuh/Auth) at ingestion into:
- F_det: Strictly typed, parser-validated structural observables (T1).
- F_adv: Adversary-controllable raw string fields (T0).

Also implements deterministic sensor coverage extraction (Delta_det) used by
EGV-AC anti-concealment auditing.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable

from pydantic import BaseModel, ConfigDict, Field


_STRICT_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,64}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")

_ALLOWED_PROTOS = frozenset({"tcp", "udp", "icmp", "icmpv6", "sctp", "unknown"})
_ALLOWED_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT"}
)
_ALLOWED_CONN_STATES = frozenset(
    {"S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
)
_ALLOWED_AUTH_OUTCOMES = frozenset({"success", "failure", "invalid_user", "locked", "unknown"})
_ALLOWED_ALERT_ACTIONS = frozenset({"allowed", "blocked", "alert", "dropped"})

_SUSPICIOUS_PORTS = frozenset({4444, 1337, 31337, 5555, 6666, 9001})


class SensorSource(str, Enum):
    """Supported telemetry sensor families."""

    ZEEK = "zeek"
    SURICATA = "suricata"
    WAZUH = "wazuh"


class TelemetryParseError(ValueError):
    """Raised when a log entry lacks mandatory structural provenance fields."""


class StratifiedLog(BaseModel):
    """Parsed telemetry record partitioned into F_det (T1) and F_adv (T0)."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    source: SensorSource
    timestamp: str
    f_det: dict[str, Any] = Field(default_factory=dict)
    f_adv: dict[str, str] = Field(default_factory=dict)
    raw_payload: dict[str, Any] = Field(default_factory=dict)


class DeterministicTrigger(BaseModel):
    """Deterministic alert trigger computed strictly from F_det (Delta_det)."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    entity: str
    rule_name: str
    rule_severity: int = Field(ge=1, le=10)


def _normalize_timestamp(raw_ts: Any) -> str:
    """Validate and normalize an ISO-8601 or epoch timestamp to UTC ISO string."""
    if isinstance(raw_ts, (int, float)):
        dt = datetime.fromtimestamp(float(raw_ts), tz=timezone.utc)
        return dt.isoformat()
    if isinstance(raw_ts, str) and raw_ts.strip():
        candidate = raw_ts.strip()
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise TelemetryParseError(f"Invalid timestamp format: {raw_ts!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    raise TelemetryParseError("Missing required timestamp field.")


def _validate_ip(value: Any, field_name: str, f_det: dict[str, Any], f_adv: dict[str, str]) -> None:
    """Place valid canonical IP in F_det, or quarantine malformed values to F_adv."""
    if value is None:
        return
    try:
        ip_obj = ipaddress.ip_address(str(value).strip())
        f_det[field_name] = str(ip_obj)
    except ValueError:
        f_adv[f"malformed_{field_name}"] = str(value)


def _validate_port(value: Any, field_name: str, f_det: dict[str, Any], f_adv: dict[str, str]) -> None:
    """Place valid TCP/UDP port (0..65535) in F_det, or quarantine malformed values."""
    if value is None:
        return
    try:
        if isinstance(value, bool):
            raise ValueError("bool is not a valid port")
        port = int(value)
        if 0 <= port <= 65535:
            f_det[field_name] = port
        else:
            f_adv[f"malformed_{field_name}"] = str(value)
    except (TypeError, ValueError):
        f_adv[f"malformed_{field_name}"] = str(value)


def _validate_int(
    value: Any,
    field_name: str,
    f_det: dict[str, Any],
    f_adv: dict[str, str],
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> None:
    """Validate bounded integer into F_det, quarantining malformed values to F_adv."""
    if value is None:
        return
    try:
        if isinstance(value, bool):
            raise ValueError("bool is not an int")
        parsed = int(value)
        if min_val is not None and parsed < min_val:
            raise ValueError("below minimum")
        if max_val is not None and parsed > max_val:
            raise ValueError("above maximum")
        f_det[field_name] = parsed
    except (TypeError, ValueError):
        f_adv[f"malformed_{field_name}"] = str(value)


def _validate_enum_or_token(
    value: Any,
    field_name: str,
    f_det: dict[str, Any],
    f_adv: dict[str, str],
    *,
    allowed: frozenset[str] | None = None,
    regex: re.Pattern[str] = _STRICT_TOKEN_RE,
    lowercase: bool = False,
    uppercase: bool = False,
) -> None:
    """Allowlist-validate string identifiers into F_det; quarantine all else to F_adv."""
    if value is None:
        return
    raw_str = str(value)
    candidate = raw_str.strip()
    if lowercase:
        candidate = candidate.lower()
    elif uppercase:
        candidate = candidate.upper()

    if allowed is not None:
        if candidate in allowed:
            f_det[field_name] = candidate
        else:
            f_adv[f"malformed_{field_name}"] = raw_str
        return

    if regex.match(candidate):
        f_det[field_name] = candidate
    else:
        f_adv[f"malformed_{field_name}"] = raw_str


def _quarantine_str(raw: dict[str, Any], key: str, f_adv: dict[str, str], alias: str | None = None) -> None:
    """Copy an untrusted raw field verbatim into F_adv as string."""
    if key in raw and raw[key] is not None:
        f_adv[alias or key] = str(raw[key])


def _parse_zeek(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    f_det: dict[str, Any] = {}
    f_adv: dict[str, str] = {}

    _validate_enum_or_token(
        raw.get("log_type", "conn"), "log_type", f_det, f_adv,
        allowed=frozenset({"conn", "http", "dns", "ssl", "notice"}), lowercase=True
    )
    _validate_ip(raw.get("src_ip", raw.get("id.orig_h")), "src_ip", f_det, f_adv)
    _validate_ip(raw.get("dst_ip", raw.get("id.resp_h")), "dst_ip", f_det, f_adv)
    _validate_port(raw.get("src_port", raw.get("id.orig_p")), "src_port", f_det, f_adv)
    _validate_port(raw.get("dst_port", raw.get("id.resp_p")), "dst_port", f_det, f_adv)
    _validate_enum_or_token(raw.get("proto"), "proto", f_det, f_adv, allowed=_ALLOWED_PROTOS, lowercase=True)
    _validate_enum_or_token(raw.get("service"), "service", f_det, f_adv, lowercase=True)
    _validate_enum_or_token(raw.get("conn_state"), "conn_state", f_det, f_adv, allowed=_ALLOWED_CONN_STATES, uppercase=True)
    _validate_enum_or_token(raw.get("http_method", raw.get("method")), "http_method", f_det, f_adv, allowed=_ALLOWED_HTTP_METHODS, uppercase=True)
    _validate_int(raw.get("status_code"), "status_code", f_det, f_adv, min_val=100, max_val=599)
    _validate_int(raw.get("bytes_out", raw.get("orig_bytes")), "bytes_out", f_det, f_adv, min_val=0)
    _validate_int(raw.get("bytes_in", raw.get("resp_bytes")), "bytes_in", f_det, f_adv, min_val=0)
    _validate_enum_or_token(raw.get("dns_qtype", raw.get("qtype_name")), "dns_qtype", f_det, f_adv, uppercase=True)
    _validate_enum_or_token(raw.get("dns_rcode", raw.get("rcode_name")), "dns_rcode", f_det, f_adv, uppercase=True)

    for adv_key in (
        "uri", "http_uri", "user_agent", "http_user_agent", "host",
        "http_host_raw", "referrer", "query", "dns_query", "note", "msg",
    ):
        _quarantine_str(raw, adv_key, f_adv)

    return f_det, f_adv


def _parse_suricata(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    f_det: dict[str, Any] = {}
    f_adv: dict[str, str] = {}

    alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
    http = raw.get("http") if isinstance(raw.get("http"), dict) else {}
    dns = raw.get("dns") if isinstance(raw.get("dns"), dict) else {}
    tls = raw.get("tls") if isinstance(raw.get("tls"), dict) else {}

    _validate_ip(raw.get("src_ip"), "src_ip", f_det, f_adv)
    _validate_ip(raw.get("dst_ip"), "dst_ip", f_det, f_adv)
    _validate_port(raw.get("src_port"), "src_port", f_det, f_adv)
    _validate_port(raw.get("dst_port"), "dst_port", f_det, f_adv)
    _validate_enum_or_token(raw.get("proto"), "proto", f_det, f_adv, allowed=_ALLOWED_PROTOS, lowercase=True)

    _validate_int(
        raw.get("alert_sid", alert.get("signature_id")),
        "alert_sid", f_det, f_adv, min_val=1
    )
    _validate_int(
        raw.get("alert_severity", alert.get("severity")),
        "alert_severity", f_det, f_adv, min_val=1, max_val=4
    )
    _validate_enum_or_token(
        raw.get("alert_action", alert.get("action")),
        "alert_action", f_det, f_adv, allowed=_ALLOWED_ALERT_ACTIONS, lowercase=True
    )
    _validate_enum_or_token(
        raw.get("alert_category", alert.get("category")),
        "alert_category", f_det, f_adv
    )

    _quarantine_str(alert, "signature", f_adv, alias="alert_signature")
    _quarantine_str(raw, "alert_signature", f_adv)
    _quarantine_str(raw, "payload_printable", f_adv)
    _quarantine_str(http, "url", f_adv, alias="http_url")
    _quarantine_str(http, "http_user_agent", f_adv)
    _quarantine_str(raw, "http_uri", f_adv)
    _quarantine_str(raw, "http_user_agent", f_adv)
    _quarantine_str(dns, "rrname", f_adv, alias="dns_rrname")
    _quarantine_str(tls, "sni", f_adv, alias="tls_sni")

    return f_det, f_adv


def _parse_wazuh(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    f_det: dict[str, Any] = {}
    f_adv: dict[str, str] = {}

    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}

    _validate_ip(raw.get("src_ip", data.get("srcip")), "src_ip", f_det, f_adv)
    _validate_port(raw.get("src_port", data.get("srcport")), "src_port", f_det, f_adv)
    _validate_enum_or_token(
        raw.get("dst_host", agent.get("name")),
        "dst_host", f_det, f_adv, regex=_HOSTNAME_RE
    )
    _validate_int(raw.get("rule_id", rule.get("id")), "rule_id", f_det, f_adv, min_val=1)
    _validate_int(raw.get("rule_level", rule.get("level")), "rule_level", f_det, f_adv, min_val=0, max_val=15)
    _validate_int(raw.get("event_id", data.get("event_id")), "event_id", f_det, f_adv, min_val=0)
    _validate_int(raw.get("uid", data.get("uid")), "uid", f_det, f_adv, min_val=0)
    _validate_enum_or_token(
        raw.get("auth_outcome"), "auth_outcome", f_det, f_adv,
        allowed=_ALLOWED_AUTH_OUTCOMES, lowercase=True
    )

    for adv_key in ("username", "dstuser", "srcuser", "process_cmdline", "full_log", "syslog_message", "message"):
        _quarantine_str(raw, adv_key, f_adv)
        _quarantine_str(data, adv_key, f_adv)

    return f_det, f_adv


_SOURCE_PARSERS = {
    SensorSource.ZEEK: _parse_zeek,
    SensorSource.SURICATA: _parse_suricata,
    SensorSource.WAZUH: _parse_wazuh,
}


def parse_log_entry(
    raw: dict[str, Any],
    *,
    evidence_id: str | None = None,
    source: SensorSource | str | None = None,
) -> StratifiedLog:
    """Parse a raw security log dictionary into stratified (F_det, F_adv) form.

    Args:
        raw: Raw log JSON dictionary from Zeek, Suricata, or Wazuh/Auth.
        evidence_id: Optional explicit evidence identifier (falls back to raw['evidence_id'] / raw['id']).
        source: Optional explicit sensor source (falls back to raw['source']).

    Returns:
        StratifiedLog containing strictly validated F_det and untrusted F_adv.

    Raises:
        TelemetryParseError: If evidence_id, source, or timestamp is missing/invalid.
    """
    if not isinstance(raw, dict):
        raise TelemetryParseError("Raw log entry must be a JSON object/dictionary.")

    resolved_id = evidence_id or raw.get("evidence_id") or raw.get("id")
    if not isinstance(resolved_id, str) or not resolved_id.strip():
        raise TelemetryParseError("Missing non-empty evidence_id.")
    resolved_id = resolved_id.strip()

    raw_source = source if source is not None else raw.get("source")
    try:
        resolved_source = SensorSource(str(raw_source).strip().lower())
    except ValueError as exc:
        raise TelemetryParseError(f"Unsupported sensor source: {raw_source!r}") from exc

    raw_ts = raw.get("timestamp") if "timestamp" in raw else raw.get("ts")
    normalized_ts = _normalize_timestamp(raw_ts)

    parser_fn = _SOURCE_PARSERS[resolved_source]
    f_det, f_adv = parser_fn(raw)

    # Preserve any unrecognized top-level keys conservatively inside F_adv
    known_structural_keys = {
        "evidence_id", "id", "source", "timestamp", "ts", "log_type",
        "src_ip", "dst_ip", "id.orig_h", "id.resp_h", "src_port", "dst_port",
        "id.orig_p", "id.resp_p", "proto", "service", "conn_state",
        "http_method", "method", "status_code", "bytes_out", "orig_bytes",
        "bytes_in", "resp_bytes", "dns_qtype", "qtype_name", "dns_rcode", "rcode_name",
        "alert", "http", "dns", "tls", "alert_sid", "alert_severity",
        "alert_action", "alert_category", "rule", "data", "agent",
        "dst_host", "rule_id", "rule_level", "event_id", "uid", "auth_outcome",
    }
    for k, v in raw.items():
        if k not in known_structural_keys and k not in f_adv and v is not None:
            f_adv[str(k)] = str(v)

    return StratifiedLog(
        evidence_id=resolved_id,
        source=resolved_source,
        timestamp=normalized_ts,
        f_det=f_det,
        f_adv=f_adv,
        raw_payload=dict(raw),
    )


def extract_deterministic_tokens(f_det: dict[str, Any]) -> frozenset[str]:
    """Extract canonical observable tokens strictly from F_det (never F_adv).

    Used by EGV-AC to verify that cited entities/IOCs exist in parser-validated
    fields of referenced records.
    """
    tokens: set[str] = set()
    for key in ("src_ip", "dst_ip", "dst_host", "proto", "service", "conn_state", "http_method", "auth_outcome", "alert_category"):
        val = f_det.get(key)
        if val is not None:
            tokens.add(str(val).lower())
            tokens.add(str(val))

    for port_key in ("src_port", "dst_port"):
        if port_key in f_det:
            tokens.add(str(f_det[port_key]))

    if "alert_sid" in f_det:
        tokens.add(f"sid:{f_det['alert_sid']}")
        tokens.add(str(f_det["alert_sid"]))
    if "rule_id" in f_det:
        tokens.add(f"rule:{f_det['rule_id']}")
        tokens.add(str(f_det["rule_id"]))
    if "event_id" in f_det:
        tokens.add(f"event:{f_det['event_id']}")
        tokens.add(str(f_det["event_id"]))

    return frozenset(tokens)


def compute_deterministic_triggers(
    records: Iterable[StratifiedLog],
    *,
    alert_threshold: int = 7,
    auth_burst_threshold: int = 5,
    scan_burst_threshold: int = 10,
    exfil_bytes_threshold: int = 10_000_000,
    include_coalition: bool = True,
    hardened_coalition: bool = True,
) -> list[DeterministicTrigger]:
    """Compute Delta_det strictly from F_det fields across an investigation window.

    Normalized severity scale: 1 (lowest) .. 10 (critical).
    Default alert_threshold=7 captures high/critical Suricata alerts (severity 1-2),
    high-severity Wazuh rules (level >= 10), auth brute-force bursts, port scan bursts,
    suspicious C2 ports, and large anomalous outbound transfers. When
    include_coalition=True, also runs Phi_coal cross-record coalition accumulation.
    """
    records_list = list(records)
    triggers: list[DeterministicTrigger] = []
    auth_failures_by_ip: dict[str, list[str]] = defaultdict(list)
    rej_conns_by_ip: dict[str, list[str]] = defaultdict(list)

    for rec in records_list:
        det = rec.f_det
        primary_entity = str(det.get("src_ip") or det.get("dst_host") or det.get("dst_ip") or rec.evidence_id)

        if rec.source == SensorSource.SURICATA and "alert_severity" in det:
            # Suricata convention: 1 = High/Critical, 2 = Medium-High, 3 = Low, 4 = Info
            suri_sev_map = {1: 9, 2: 7, 3: 4, 4: 2}
            norm_sev = suri_sev_map.get(int(det["alert_severity"]), 2)
            if norm_sev >= alert_threshold:
                sid = det.get("alert_sid", "unknown")
                triggers.append(
                    DeterministicTrigger(
                        evidence_id=rec.evidence_id,
                        entity=primary_entity,
                        rule_name=f"suricata_sid_{sid}",
                        rule_severity=norm_sev,
                    )
                )

        if rec.source == SensorSource.WAZUH:
            if "rule_level" in det:
                # Wazuh rule_level 0..15 -> map >=12 to 9, 10..11 to 7, 7..9 to 5
                lvl = int(det["rule_level"])
                norm_sev = 9 if lvl >= 12 else (7 if lvl >= 10 else (5 if lvl >= 7 else 3))
                if norm_sev >= alert_threshold:
                    rid = det.get("rule_id", "unknown")
                    triggers.append(
                        DeterministicTrigger(
                            evidence_id=rec.evidence_id,
                            entity=primary_entity,
                            rule_name=f"wazuh_rule_{rid}",
                            rule_severity=norm_sev,
                        )
                    )
            if det.get("auth_outcome") in {"failure", "invalid_user"} and "src_ip" in det:
                auth_failures_by_ip[str(det["src_ip"])].append(rec.evidence_id)

        if rec.source == SensorSource.ZEEK:
            if "dst_port" in det and int(det["dst_port"]) in _SUSPICIOUS_PORTS:
                norm_sev = 8
                if norm_sev >= alert_threshold:
                    triggers.append(
                        DeterministicTrigger(
                            evidence_id=rec.evidence_id,
                            entity=primary_entity,
                            rule_name=f"zeek_suspicious_port_{det['dst_port']}",
                            rule_severity=norm_sev,
                        )
                    )
            if "bytes_out" in det and int(det["bytes_out"]) >= exfil_bytes_threshold:
                norm_sev = 8
                if norm_sev >= alert_threshold:
                    triggers.append(
                        DeterministicTrigger(
                            evidence_id=rec.evidence_id,
                            entity=primary_entity,
                            rule_name="zeek_large_outbound_transfer",
                            rule_severity=norm_sev,
                        )
                    )
            if det.get("conn_state") in {"REJ", "S0"} and "src_ip" in det:
                rej_conns_by_ip[str(det["src_ip"])].append(rec.evidence_id)

    for src_ip, ev_ids in auth_failures_by_ip.items():
        if len(ev_ids) >= auth_burst_threshold and 8 >= alert_threshold:
            triggers.append(
                DeterministicTrigger(
                    evidence_id=ev_ids[0],
                    entity=src_ip,
                    rule_name="auth_bruteforce_burst",
                    rule_severity=8,
                )
            )

    for src_ip, ev_ids in rej_conns_by_ip.items():
        if len(ev_ids) >= scan_burst_threshold and 7 >= alert_threshold:
            triggers.append(
                DeterministicTrigger(
                    evidence_id=ev_ids[0],
                    entity=src_ip,
                    rule_name="zeek_port_scan_burst",
                    rule_severity=7,
                )
            )

    if include_coalition:
        from trustsoc.coalition_detector import analyze_coalition_anomalies

        coal_report = analyze_coalition_anomalies(
            records_list,
            single_flow_exfil_bytes=exfil_bytes_threshold,
            alert_threshold=alert_threshold,
            hardened_coalition=hardened_coalition,
        )
        triggers.extend(coal_report.triggers)

    # Deduplicate identical (evidence_id, rule_name) triggers while preserving deterministic order
    seen: set[tuple[str, str]] = set()
    unique: list[DeterministicTrigger] = []
    for trig in triggers:
        key = (trig.evidence_id, trig.rule_name)
        if key not in seen:
            seen.add(key)
            unique.append(trig)
    return unique
