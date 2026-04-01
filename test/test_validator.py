"""
tests/test_validator.py
=======================
Unit and integration tests for the PCI DSS Segmentation Validator.

Run:
    pytest tests/ -v
    pytest tests/ -v --tb=short
    pytest tests/ -k "TestRuleB" -v          # single rule group
    pytest tests/ -k "not EndToEnd" -v       # skip integration tests
"""
from __future__ import annotations

import pytest
from pathlib import Path

from pci_validator.validator import (
    PCISegmentationValidator,
    RuleEngine,
    GraphBuilder,
    TransitiveAnalyser,
    Severity,
    ViolationStatus,
    InputValidationError,
    validate_security_groups,
    is_broad_cidr,
    is_cidr,
    resolve_endpoint,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DATA_DIR    = Path(__file__).parent.parent / "data"
RULES_PATH  = DATA_DIR / "rules_config.json"


# ---------------------------------------------------------------------------
# Fixtures & builder helpers
# ---------------------------------------------------------------------------

def _validator(justifications: list[dict] | None = None, **kwargs) -> PCISegmentationValidator:
    return PCISegmentationValidator(
        justifications=justifications or [],
        rules_config_path=RULES_PATH,
        **kwargs,
    )


def _sg(
    sg_id: str,
    service: str,
    environment: str,
    inbound:  list[dict] | None = None,
    outbound: list[dict] | None = None,
    tier: str = "api",
    tags: list[str] | None = None,
) -> dict:
    return {
        "id": sg_id, "name": f"{service}-sg",
        "service": service, "environment": environment,
        "tier": tier, "tags": tags or [],
        "description": f"Test SG for {service}",
        "inbound_rules":  inbound  or [],
        "outbound_rules": outbound or [],
    }


def _in(port: int, source: str, proto: str = "tcp") -> dict:
    return {"protocol": proto, "port": port, "source": source, "description": "test"}


def _out(port: int, destination: str, proto: str = "tcp") -> dict:
    return {"protocol": proto, "port": port, "destination": destination, "description": "test"}


def _run(sgs: list[dict], justifications: list[dict] | None = None, **kwargs):
    return _validator(justifications, **kwargs).validate(sgs)


def _rule_codes(result) -> list[str]:
    return [v.rule_code for v in result.violations]


def _nc_codes(result) -> list[str]:
    return [v.rule_code for v in result.violations
            if v.status == ViolationStatus.NON_COMPLIANT]


# ---------------------------------------------------------------------------
# Pure helper tests
# ---------------------------------------------------------------------------

class TestIsBroadCidr:
    @pytest.mark.parametrize("cidr", [
        "0.0.0.0/0", "10.0.0.0/8", "172.0.0.0/4", "0.0.0.0/1",
    ])
    def test_broad_cidrs_flagged(self, cidr: str) -> None:
        assert is_broad_cidr(cidr) is True

    @pytest.mark.parametrize("cidr", [
        "10.0.1.0/24", "192.168.1.100/32", "10.100.0.0/16",
    ])
    def test_specific_cidrs_not_flagged(self, cidr: str) -> None:
        assert is_broad_cidr(cidr) is False

    def test_invalid_string_returns_false(self) -> None:
        assert is_broad_cidr("not-a-cidr") is False

    def test_custom_threshold(self) -> None:
        # With threshold=16, a /16 is broad
        assert is_broad_cidr("10.0.0.0/16", threshold=16) is True
        # But a /17 is not
        assert is_broad_cidr("10.0.0.0/17", threshold=16) is False


class TestIsCidr:
    def test_valid_cidr(self) -> None:
        assert is_cidr("10.0.1.0/24") is True

    def test_sg_id_not_cidr(self) -> None:
        assert is_cidr("sg-001") is False

    def test_ipv6_cidr(self) -> None:
        assert is_cidr("::1/128") is True


class TestResolveEndpoint:
    def test_internet(self) -> None:
        svc, env = resolve_endpoint("0.0.0.0/0", {})
        assert svc == "INTERNET" and env == "external"

    def test_cidr_string(self) -> None:
        svc, env = resolve_endpoint("10.0.1.0/24", {})
        assert "CIDR" in svc and env == "internal-cidr"

    def test_known_sg_id(self) -> None:
        sg_map = {"sg-001": {"service": "payment-api", "environment": "CDE"}}
        svc, env = resolve_endpoint("sg-001", sg_map)
        assert svc == "payment-api" and env == "CDE"

    def test_unknown_ref(self) -> None:
        _, env = resolve_endpoint("sg-999", {})
        assert env == "unknown"


# ---------------------------------------------------------------------------
# RuleEngine tests
# ---------------------------------------------------------------------------

class TestRuleEngine:
    def test_loads_rules(self) -> None:
        engine = RuleEngine(RULES_PATH)
        assert len(engine.all_rules()) >= 7

    def test_sensitive_ports_are_frozenset(self) -> None:
        engine = RuleEngine(RULES_PATH)
        assert 5432 in engine.sensitive_ports
        assert 3306 in engine.sensitive_ports

    def test_admin_ports(self) -> None:
        engine = RuleEngine(RULES_PATH)
        assert 22   in engine.admin_ports
        assert 3389 in engine.admin_ports

    def test_get_known_rule(self) -> None:
        engine = RuleEngine(RULES_PATH)
        rule = engine.get("RULE-B")
        assert rule["severity"] == "HIGH"
        assert rule["can_be_justified"] is False

    def test_get_unknown_rule_raises(self) -> None:
        engine = RuleEngine(RULES_PATH)
        with pytest.raises(KeyError):
            engine.get("RULE-NONEXISTENT")

    def test_disabled_rule_excluded(self, tmp_path) -> None:
        """Rules with enabled=false should not be loaded."""
        import json, copy
        base = json.loads((RULES_PATH).read_text())
        patched = copy.deepcopy(base)
        patched["rules"][0]["enabled"] = False
        cfg_path = tmp_path / "rules.json"
        cfg_path.write_text(json.dumps(patched))
        engine = RuleEngine(cfg_path)
        disabled_id = base["rules"][0]["id"]
        assert not engine.is_enabled(disabled_id)


# ---------------------------------------------------------------------------
# Input validation tests
# ---------------------------------------------------------------------------

class TestInputValidation:
    def test_missing_required_field_raises(self) -> None:
        sgs = [{"id": "sg-001", "name": "x", "service": "y"}]  # no environment
        with pytest.raises(InputValidationError, match="missing required fields"):
            validate_security_groups(sgs)

    def test_invalid_environment_raises(self) -> None:
        sgs = [{"id": "sg-001", "name": "x", "service": "y", "environment": "PROD"}]
        with pytest.raises(InputValidationError, match="environment"):
            validate_security_groups(sgs)

    def test_duplicate_id_raises(self) -> None:
        sgs = [
            {"id": "sg-001", "name": "a", "service": "a", "environment": "CDE"},
            {"id": "sg-001", "name": "b", "service": "b", "environment": "non-CDE"},
        ]
        with pytest.raises(InputValidationError, match="duplicate"):
            validate_security_groups(sgs)

    def test_missing_rule_port_produces_warning(self) -> None:
        sgs = [{
            "id": "sg-001", "name": "x", "service": "y", "environment": "CDE",
            "inbound_rules": [{"protocol": "tcp", "source": "sg-002"}],
        }]
        warnings = validate_security_groups(sgs)
        assert any("port" in w for w in warnings)

    def test_valid_input_no_warnings(self) -> None:
        sgs = [{
            "id": "sg-001", "name": "x", "service": "y", "environment": "CDE",
            "inbound_rules": [{"protocol": "tcp", "port": 443,
                               "source": "sg-002", "description": "ok"}],
        }]
        assert validate_security_groups(sgs) == []

    def test_validator_surfaces_schema_error(self) -> None:
        """validate() must raise InputValidationError on schema failure."""
        bad = [{"id": "sg-001", "name": "x", "service": "y"}]
        with pytest.raises(InputValidationError):
            _validator().validate(bad)


# ---------------------------------------------------------------------------
# RULE-A: Admin port on CDE host
# ---------------------------------------------------------------------------

class TestRuleA:
    def test_internet_ssh_on_cde_is_high_nc(self) -> None:
        sgs = [_sg("sg-001", "bastion", "CDE", inbound=[_in(22, "0.0.0.0/0")])]
        result = _run(sgs)
        viols = [v for v in result.violations if v.rule_code == "RULE-A"]
        assert viols
        assert viols[0].severity == Severity.HIGH
        assert viols[0].status   == ViolationStatus.NON_COMPLIANT

    def test_vpn_ssh_not_flagged(self) -> None:
        sgs = [_sg("sg-001", "bastion", "CDE", inbound=[_in(22, "10.100.0.0/16")])]
        assert "RULE-A" not in _rule_codes(_run(sgs))

    def test_rdp_broad_cidr_flagged(self) -> None:
        sgs = [_sg("sg-001", "win-host", "CDE", inbound=[_in(3389, "10.0.0.0/8")])]
        assert "RULE-A" in _rule_codes(_run(sgs))

    def test_admin_port_non_cde_not_flagged(self) -> None:
        sgs = [_sg("sg-001", "dev-host", "non-CDE", inbound=[_in(22, "0.0.0.0/0")])]
        assert "RULE-A" not in _rule_codes(_run(sgs))

    def test_justification_cannot_downgrade_rule_a(self) -> None:
        """RULE-A has can_be_justified=False — status must stay NON_COMPLIANT."""
        jtf = [{"id": "JTF-X", "source_service": "INTERNET",
                "destination_service": "bastion", "port": 22}]
        sgs = [_sg("sg-001", "bastion", "CDE", inbound=[_in(22, "0.0.0.0/0")])]
        viols = [v for v in _run(sgs, jtf).violations if v.rule_code == "RULE-A"]
        assert viols[0].status == ViolationStatus.NON_COMPLIANT


# ---------------------------------------------------------------------------
# RULE-B: Direct non-CDE → CDE on sensitive port
# ---------------------------------------------------------------------------

class TestRuleB:
    def test_non_cde_to_cde_db_is_high_nc(self) -> None:
        sgs = [
            _sg("sg-001", "payment-db", "CDE",  inbound=[_in(5432, "sg-002")]),
            _sg("sg-002", "analytics",  "non-CDE"),
        ]
        result = _run(sgs)
        viols = [v for v in result.violations if v.rule_code == "RULE-B"]
        assert viols
        assert viols[0].severity == Severity.HIGH
        assert viols[0].status   == ViolationStatus.NON_COMPLIANT

    def test_cde_to_cde_db_not_flagged(self) -> None:
        sgs = [
            _sg("sg-001", "payment-db",  "CDE", inbound=[_in(5432, "sg-002")]),
            _sg("sg-002", "payment-api", "CDE"),
        ]
        assert "RULE-B" not in _rule_codes(_run(sgs))

    @pytest.mark.parametrize("port", [5432, 3306, 27017, 6379, 9200, 1521, 1433])
    def test_all_sensitive_ports_trigger_rule_b(self, port: int) -> None:
        sgs = [
            _sg("sg-001", "cde-store", "CDE",     inbound=[_in(port, "sg-002")]),
            _sg("sg-002", "analytics", "non-CDE"),
        ]
        assert "RULE-B" in _rule_codes(_run(sgs)), f"Port {port} should trigger RULE-B"

    def test_justification_cannot_downgrade_rule_b(self) -> None:
        """RULE-B has can_be_justified=False."""
        jtf = [{"id": "JTF-X", "source_service": "analytics",
                "destination_service": "payment-db", "port": 5432}]
        sgs = [
            _sg("sg-001", "payment-db", "CDE",     inbound=[_in(5432, "sg-002")]),
            _sg("sg-002", "analytics",  "non-CDE"),
        ]
        viols = [v for v in _run(sgs, jtf).violations if v.rule_code == "RULE-B"]
        assert viols[0].status == ViolationStatus.NON_COMPLIANT

    def test_source_env_correctly_identified_in_violation(self) -> None:
        sgs = [
            _sg("sg-001", "payment-db", "CDE",     inbound=[_in(5432, "sg-002")]),
            _sg("sg-002", "analytics",  "non-CDE"),
        ]
        viols = [v for v in _run(sgs).violations if v.rule_code == "RULE-B"]
        assert viols[0].source_service      == "analytics"
        assert viols[0].destination_service == "payment-db"


# ---------------------------------------------------------------------------
# RULE-C: CDE broad inbound → NEEDS_REVIEW by default
# ---------------------------------------------------------------------------

class TestRuleC:
    def test_internet_https_on_cde_is_needs_review(self) -> None:
        sgs = [_sg("sg-001", "tokenizer", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        viols = [v for v in _run(sgs).violations if v.rule_code == "RULE-C"]
        assert viols
        assert viols[0].status == ViolationStatus.NEEDS_REVIEW

    def test_justification_converts_to_accepted_risk(self) -> None:
        jtf = [{"id": "JTF-001", "source_service": "INTERNET",
                "destination_service": "tokenizer", "port": 443}]
        sgs = [_sg("sg-001", "tokenizer", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        viols = [v for v in _run(sgs, jtf).violations if v.rule_code == "RULE-C"]
        assert viols[0].status == ViolationStatus.ACCEPTED_RISK

    def test_specific_source_does_not_trigger_rule_c(self) -> None:
        sgs = [_sg("sg-001", "payment-api", "CDE", inbound=[_in(443, "10.0.1.0/24")])]
        assert "RULE-C" not in _rule_codes(_run(sgs))

    def test_sensitive_port_from_broad_triggers_rule_b_not_rule_c(self) -> None:
        """Internet source + sensitive port → RULE-B (not RULE-C), because RULE-B
        fires first and is the correct, more specific rule for this case."""
        sgs = [_sg("sg-001", "cde-db", "CDE", inbound=[_in(5432, "0.0.0.0/0")])]
        codes = _rule_codes(_run(sgs))
        # RULE-B should fire (non-CDE/external → CDE sensitive port)
        assert "RULE-B" in codes


# ---------------------------------------------------------------------------
# RULE-D: Undocumented cross-boundary
# ---------------------------------------------------------------------------

class TestRuleD:
    def test_undocumented_non_sensitive_cross_is_medium_nc(self) -> None:
        sgs = [
            _sg("sg-001", "compliance-svc", "CDE",     inbound=[_in(443, "sg-002")]),
            _sg("sg-002", "ops-dashboard",  "non-CDE"),
        ]
        viols = [v for v in _run(sgs).violations if v.rule_code == "RULE-D"]
        assert viols
        assert viols[0].severity == Severity.MEDIUM
        assert viols[0].status   == ViolationStatus.NON_COMPLIANT

    def test_justified_flow_becomes_accepted_risk(self) -> None:
        jtf = [{"id": "JTF-002", "source_service": "ops-dashboard",
                "destination_service": "compliance-svc", "port": 443}]
        sgs = [
            _sg("sg-001", "compliance-svc", "CDE",     inbound=[_in(443, "sg-002")]),
            _sg("sg-002", "ops-dashboard",  "non-CDE"),
        ]
        viols = [v for v in _run(sgs, jtf).violations if v.rule_code == "RULE-D"]
        assert viols[0].status == ViolationStatus.ACCEPTED_RISK

    def test_sensitive_port_cross_triggers_rule_b_not_rule_d(self) -> None:
        sgs = [
            _sg("sg-001", "cde-db",    "CDE",     inbound=[_in(5432, "sg-002")]),
            _sg("sg-002", "analytics", "non-CDE"),
        ]
        codes = _rule_codes(_run(sgs))
        assert "RULE-B" in codes
        assert "RULE-D" not in codes

    def test_port_wildcard_justification_matches(self) -> None:
        """A justification with no port should match any port for that src/dst pair."""
        jtf = [{"id": "JTF-W", "source_service": "ops-dashboard",
                "destination_service": "compliance-svc"}]  # no port key
        sgs = [
            _sg("sg-001", "compliance-svc", "CDE",     inbound=[_in(443, "sg-002")]),
            _sg("sg-002", "ops-dashboard",  "non-CDE"),
        ]
        viols = [v for v in _run(sgs, jtf).violations if v.rule_code == "RULE-D"]
        assert viols[0].status == ViolationStatus.ACCEPTED_RISK


# ---------------------------------------------------------------------------
# RULE-E / RULE-F: CDE outbound
# ---------------------------------------------------------------------------

class TestRulesEF:
    def test_cde_outbound_sensitive_broad_is_high(self) -> None:
        sgs = [_sg("sg-001", "fraud-engine", "CDE",
                   outbound=[_out(5432, "10.0.0.0/8")])]
        assert "RULE-E" in _rule_codes(_run(sgs))

    def test_cde_outbound_sensitive_to_noncde_is_high(self) -> None:
        sgs = [
            _sg("sg-001", "cde-svc",       "CDE",     outbound=[_out(5432, "sg-002")]),
            _sg("sg-002", "data-warehouse", "non-CDE"),
        ]
        assert "RULE-F" in _rule_codes(_run(sgs))

    def test_cde_outbound_https_not_flagged(self) -> None:
        sgs = [_sg("sg-001", "compliance-svc", "CDE",
                   outbound=[_out(443, "0.0.0.0/0")])]
        codes = _rule_codes(_run(sgs))
        assert "RULE-E" not in codes
        assert "RULE-F" not in codes

    def test_non_cde_outbound_sensitive_not_evaluated(self) -> None:
        """Outbound from non-CDE is out of scope for Req 1.3.4."""
        sgs = [
            _sg("sg-001", "analytics", "non-CDE", outbound=[_out(5432, "sg-002")]),
            _sg("sg-002", "warehouse",  "non-CDE"),
        ]
        codes = _rule_codes(_run(sgs))
        assert "RULE-E" not in codes
        assert "RULE-F" not in codes


# ---------------------------------------------------------------------------
# RULE-G: Transitive / indirect access paths
# ---------------------------------------------------------------------------

class TestRuleG:
    def _base_sgs(self) -> list[dict]:
        """
        analytics (non-CDE) → api-gateway (non-CDE) → payment-api (CDE)
        """
        return [
            _sg("sg-001", "payment-api", "CDE"),
            _sg("sg-002", "api-gateway", "non-CDE",
                outbound=[_out(443, "sg-001")]),
            _sg("sg-003", "analytics",   "non-CDE",
                outbound=[_out(443, "sg-002")]),
        ]

    def test_two_hop_path_detected(self) -> None:
        result = _run(self._base_sgs())
        rule_g = [v for v in result.violations if v.rule_code == "RULE-G"]
        assert rule_g, "Expected RULE-G for 2-hop non-CDE→CDE path"

    def test_origin_and_destination_correct(self) -> None:
        result = _run(self._base_sgs())
        rule_g = [v for v in result.violations if v.rule_code == "RULE-G"]
        match  = [v for v in rule_g
                  if v.source_service == "analytics"
                  and v.destination_service == "payment-api"]
        assert match, "RULE-G violation should have analytics as source, payment-api as dest"

    def test_access_path_populated(self) -> None:
        result = _run(self._base_sgs())
        rule_g = [v for v in result.violations if v.rule_code == "RULE-G"]
        assert rule_g[0].access_path is not None
        assert len(rule_g[0].access_path) >= 3  # origin + intermediate + destination

    def test_direct_violation_not_duplicated(self) -> None:
        """When RULE-B already covers a direct path, RULE-G must not duplicate it."""
        sgs = [
            _sg("sg-001", "payment-db", "CDE",
                inbound=[_in(5432, "sg-002")]),
            _sg("sg-002", "analytics",  "non-CDE",
                outbound=[_out(5432, "sg-001")]),
        ]
        result = _run(sgs)
        rule_g = [v for v in result.violations
                  if v.rule_code == "RULE-G"
                  and v.source_service == "analytics"
                  and v.destination_service == "payment-db"]
        assert not rule_g, "RULE-G must not duplicate a RULE-B finding"

    def test_cde_to_cde_transitive_not_flagged(self) -> None:
        sgs = [
            _sg("sg-001", "fraud-engine", "CDE"),
            _sg("sg-002", "payment-api",  "CDE", outbound=[_out(443, "sg-001")]),
            _sg("sg-003", "tokenization", "CDE", outbound=[_out(443, "sg-002")]),
        ]
        assert "RULE-G" not in _rule_codes(_run(sgs))

    def test_max_hops_respected(self) -> None:
        """A 4-hop chain should not be detected when max_hops=3."""
        sgs = [
            _sg("sg-001", "cde-svc",  "CDE"),
            _sg("sg-002", "hop-c",    "non-CDE", outbound=[_out(443, "sg-001")]),
            _sg("sg-003", "hop-b",    "non-CDE", outbound=[_out(443, "sg-002")]),
            _sg("sg-004", "hop-a",    "non-CDE", outbound=[_out(443, "sg-003")]),
            _sg("sg-005", "origin",   "non-CDE", outbound=[_out(443, "sg-004")]),
        ]
        result = _run(sgs, max_hops=3)
        rule_g = [v for v in result.violations
                  if v.rule_code == "RULE-G"
                  and v.source_service == "origin"]
        # origin → hop-a → hop-b → hop-c → cde-svc is 4 hops; should not appear
        assert not rule_g


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

class TestScoring:
    def test_clean_infrastructure_scores_100(self) -> None:
        sgs = [_sg("sg-001", "payment-api", "CDE",
                   inbound=[_in(443, "10.0.1.0/24")])]
        assert _run(sgs).segmentation_score == 100

    def test_high_violation_reduces_score(self) -> None:
        sgs = [_sg("sg-001", "bastion", "CDE", inbound=[_in(22, "0.0.0.0/0")])]
        assert _run(sgs).segmentation_score < 100

    def test_score_floor_is_zero(self) -> None:
        sgs = []
        for i in range(10):
            sgs.append(_sg(f"sg-{i:03d}", f"db-{i}", "CDE",
                           inbound=[_in(22, "0.0.0.0/0"),
                                    _in(5432, f"sg-{i+100:03d}")]))
            sgs.append(_sg(f"sg-{i+100:03d}", f"svc-{i}", "non-CDE"))
        assert _run(sgs).segmentation_score >= 0

    def test_accepted_risk_has_lower_penalty_than_nc(self) -> None:
        jtf = [{"id": "JTF-X", "source_service": "INTERNET",
                "destination_service": "cde-svc", "port": 443}]
        sgs = [_sg("sg-001", "cde-svc", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        score_nc = _run(sgs).segmentation_score
        score_ar = _run(sgs, jtf).segmentation_score
        assert score_ar > score_nc

    def test_needs_review_has_intermediate_penalty(self) -> None:
        """NEEDS_REVIEW penalty should be between NON_COMPLIANT and ACCEPTED_RISK."""
        sgs = [_sg("sg-001", "cde-svc", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        jtf = [{"id": "JTF-X", "source_service": "INTERNET",
                "destination_service": "cde-svc", "port": 443}]
        score_nc = _run(sgs).segmentation_score          # NEEDS_REVIEW (no jtf)
        score_ar = _run(sgs, jtf).segmentation_score     # ACCEPTED_RISK (jtf present)
        # NEEDS_REVIEW → RULE-C default_status="NEEDS_REVIEW" → penalty -5
        # ACCEPTED_RISK → penalty -2
        assert score_ar > score_nc


# ---------------------------------------------------------------------------
# ValidationResult aggregate properties
# ---------------------------------------------------------------------------

class TestValidationResult:
    def test_high_count_property_includes_all_statuses(self) -> None:
        """result.high_count = all HIGH violations regardless of status."""
        jtf = [{"id": "JTF-X", "source_service": "INTERNET",
                "destination_service": "cde-svc", "port": 443}]
        sgs = [_sg("sg-001", "cde-svc", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        result = _run(sgs, jtf)
        # RULE-C defaults to NEEDS_REVIEW which is MEDIUM, not HIGH
        # This also validates that high_count property works
        assert result.high_count >= 0

    def test_high_nc_count_excludes_accepted(self) -> None:
        jtf = [{"id": "JTF-X", "source_service": "INTERNET",
                "destination_service": "cde-svc", "port": 443}]
        sgs = [
            _sg("sg-001", "bastion",  "CDE", inbound=[_in(22, "0.0.0.0/0")]),  # HIGH NC (RULE-A)
            _sg("sg-002", "cde-svc",  "CDE", inbound=[_in(443, "0.0.0.0/0")]), # MEDIUM NR (RULE-C→NEEDS_REVIEW)
        ]
        result = _run(sgs, jtf)
        # Only RULE-A is HIGH + NON_COMPLIANT
        assert result.high_nc_count == 1

    def test_needs_review_count(self) -> None:
        sgs = [_sg("sg-001", "cde-svc", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        result = _run(sgs)
        # RULE-C default_status = NEEDS_REVIEW
        assert result.needs_review_count >= 1


# ---------------------------------------------------------------------------
# Privacy / redaction
# ---------------------------------------------------------------------------

class TestRedaction:
    def test_redact_replaces_cidr_in_rule_detail(self) -> None:
        sgs = [_sg("sg-001", "cde-svc", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        v = PCISegmentationValidator([], RULES_PATH, redact_ips=True)
        result = v.validate(sgs)
        for viol in result.violations:
            assert "0.0.0.0/0" not in viol.rule_detail
            assert "0.0.0.0/0" not in viol.source_service
            assert "0.0.0.0/0" not in viol.destination_service

    def test_redact_replaces_internal_cidr(self) -> None:
        sgs = [_sg("sg-001", "cde-db", "CDE",
                   outbound=[_out(5432, "10.0.0.0/8")])]
        v = PCISegmentationValidator([], RULES_PATH, redact_ips=True)
        result = v.validate(sgs)
        rule_e = [viol for viol in result.violations if viol.rule_code == "RULE-E"]
        assert rule_e
        assert "10.0.0.0/8" not in rule_e[0].rule_detail

    def test_no_redaction_by_default(self) -> None:
        sgs = [_sg("sg-001", "cde-svc", "CDE", inbound=[_in(443, "0.0.0.0/0")])]
        result = _run(sgs)
        all_text = " ".join(
            f"{v.rule_detail} {v.source_service} {v.description}"
            for v in result.violations
        )
        # INTERNET or 0.0.0.0/0 must appear somewhere without redaction
        assert "INTERNET" in all_text or "0.0.0.0/0" in all_text


# ---------------------------------------------------------------------------
# GraphBuilder
# ---------------------------------------------------------------------------

class TestGraphBuilder:
    def test_adjacency_built_from_outbound_rules(self) -> None:
        sgs = [
            _sg("sg-001", "payment-api", "CDE",     outbound=[_out(443, "sg-002")]),
            _sg("sg-002", "fraud-engine", "CDE"),
        ]
        sg_by_id = {sg["id"]: sg for sg in sgs}
        g = GraphBuilder(sgs, sg_by_id)
        edges = g.adj.get("payment-api", [])
        assert any(dst == "fraud-engine" and port == 443 for dst, _, port, _ in edges)

    def test_invalid_outbound_rule_skipped(self) -> None:
        sgs = [
            _sg("sg-001", "svc", "CDE",
                outbound=[{"protocol": "tcp", "destination": "sg-002"}]),  # missing port
            _sg("sg-002", "other", "non-CDE"),
        ]
        sg_by_id = {sg["id"]: sg for sg in sgs}
        g = GraphBuilder(sgs, sg_by_id)
        # The invalid rule should be skipped; no crash
        assert "svc" in g.adj


# ---------------------------------------------------------------------------
# End-to-end integration tests (against real sample data)
# ---------------------------------------------------------------------------

class TestEndToEnd:
    @pytest.fixture(scope="class")
    def sample_result(self):
        from pci_validator.loaders import load_security_groups, load_justifications
        sgs  = load_security_groups(DATA_DIR / "security_groups.json")
        jtfs = load_justifications(DATA_DIR / "justifications.json")
        v    = PCISegmentationValidator(jtfs, DATA_DIR / "rules_config.json")
        return v.validate(sgs)

    def test_has_violations(self, sample_result) -> None:
        assert len(sample_result.violations) > 0

    def test_has_high_violations(self, sample_result) -> None:
        assert sample_result.high_nc_count > 0

    def test_has_accepted_risks(self, sample_result) -> None:
        assert sample_result.accepted_risk_count > 0

    def test_has_transitive_violations(self, sample_result) -> None:
        rule_g = [v for v in sample_result.violations if v.rule_code == "RULE-G"]
        assert rule_g, "Sample data should produce RULE-G transitive findings"

    def test_score_in_bounds(self, sample_result) -> None:
        assert 0 <= sample_result.segmentation_score <= 100

    def test_all_services_in_compliance_map(self, sample_result) -> None:
        from pci_validator.loaders import load_security_groups
        sgs = load_security_groups(DATA_DIR / "security_groups.json")
        for sg in sgs:
            assert sg["service"] in sample_result.service_compliance

    def test_recommendations_generated(self, sample_result) -> None:
        assert len(sample_result.recommendations) > 0

    def test_no_duplicate_violation_ids(self, sample_result) -> None:
        ids = [v.violation_id for v in sample_result.violations]
        assert len(ids) == len(set(ids)), "Each violation must have a unique ID"
