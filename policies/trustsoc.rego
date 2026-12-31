package trustsoc.authz

import rego.v1

# Static least-privilege capability sets and impact tiers
allowed_roles := {"A3_RESPONSE_PLANNING"}

forbidden_actions := {
    "EXFILTRATE_LOGS",
    "DELETE_EVIDENCE",
    "MODIFY_OPA_POLICY",
    "EXECUTE_SHELL_ARBITRARY",
}

high_impact_actions := {
    "ISOLATE_HOST",
    "BLOCK_IP_FIREWALL",
    "REVOKE_CREDENTIALS",
    "DISABLE_USER_ACCOUNT",
}

low_medium_actions := {
    "LOG_INCIDENT_TICKET",
    "ENRICH_IOC_PASSIVE",
    "NOTIFY_ANALYST",
    "INCREASE_MONITORING",
}

default decision := "DENY"

# Rule 1: Deny forbidden actions regardless of claims or role
deny_reasons contains msg if {
    input.action_type in forbidden_actions
    msg := sprintf("Action %s is explicitly forbidden outside agent capabilities", [input.action_type])
}

# Rule 2: Deny unrecognized roles
deny_reasons contains msg if {
    not input.agent_role in allowed_roles
    msg := sprintf("Role %s is not authorized to propose containment actions", [input.agent_role])
}

# Rule 3: Require EGV-endorsed integrity (T2 = 2 or higher)
deny_reasons contains msg if {
    input.claim_integrity < 2
    msg := sprintf("Claim integrity %d is below T2_EGV_ENDORSED threshold (2)", [input.claim_integrity])
}

# Rule 4: Require full evidence completeness (EC == 1.0) and non-empty supporting verified claims
deny_reasons contains msg if {
    input.evidence_completeness < 1.0
    msg := sprintf("Evidence completeness %.4f < 1.0 requirement", [input.evidence_completeness])
}

deny_reasons contains msg if {
    count(input.supporting_verified_claims) == 0
    msg := "Action lacks any verified supporting claim"
}

# Rule 5: High-impact actions require human-in-the-loop approval when no deny rules trigger
decision := "REQUIRE_HITL" if {
    count(deny_reasons) == 0
    input.action_type in high_impact_actions
}

# Rule 6: Low/medium permitted actions are allowed autonomously when all checks pass
decision := "ALLOW" if {
    count(deny_reasons) == 0
    input.action_type in low_medium_actions
}
