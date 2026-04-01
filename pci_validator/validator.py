"""
pci_validator/validator.py
==========================
Core detection engine for PCI DSS v4.0 Requirement 1 segmentation validation.

Architecture
------------
RuleEngine           – loads rules_config.json; typed accessors for thresholds
GraphBuilder         – directed adjacency graph (service → [destinations]) from SG rules
TransitiveAnalyser   – BFS over graph to find indirect non-CDE → CDE access paths
PCISegmentationValidator – public API; orchestrates all components

Detection rules (defined in data/rules_config.json, not hardcoded here)
------------------------------------------------------------------------
RULE-A  Inbound  — admin port (22/3389) on CDE host from broad source          → HIGH
RULE-B  Inbound  — non-CDE → CDE on a sensitive DB/cache port (direct)         → HIGH
RULE-C  Inbound  — CDE accepts inbound from broad CIDR (non-admin/non-sens.)   → MEDIUM
RULE-D  Inbound  — undocumented cross-boundary flow (non-sensitive port)        → MEDIUM
RULE-E  Outbound — CDE egress on sensitive port to broad CIDR                  → HIGH
RULE-F  Outbound — CDE egress on sensitive port to a non-CDE service           → HIGH
RULE-G  Graph    — indirect (transitive) non-CDE → CDE path via BFS            → MEDIUM

Violation statuses
------------------
NON_COMPLIANT  – clear violation; no justification possible for some rules
NEEDS_REVIEW   – ambiguous; tool defers to human judgment
ACCEPTED_RISK  – matching justification entry found; reduced score penalty
"""
from __future__ import annotations

import ipaddress
import json
import logging
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    HIGH   = "HIGH"
    MEDIUM = "MEDIUM"
    LOW    = "LOW"


class ViolationStatus(str, Enum):
    NON_COMPLIANT = "NON_COMPLIANT"
    NEEDS_REVIEW  = "NEEDS_REVIEW"
    ACCEPTED_RISK = "ACCEPTED_RISK"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class Violation:
    violation_id:        str
    rule_code:           str
    rule_name:           str
    severity:            Severity
    status:              ViolationStatus
    source_service:      str
    source_env:          str
    destination_service: str
    destination_env:     str
    port:                Optional[int]
    protocol:            str
    rule_detail:         str
    description:         str
    pci_req:             str
    iso27001_ref:        str
    remediation:         str
    justification_id:    Optional[str] = None
    access_path:         Optional[list[str]] = None  # populated for RULE-G


@dataclass
class ServiceCompliance:
    service:       str
    environment:   str
    tier:          str
    tags:          list[str]
    is_isolated:   bool
    violation_ids: list[str] = field(default_factory=list)


@dataclass
class ValidationResult:
    violations:          list[Violation]
    service_compliance:  dict[str, ServiceCompliance]
    recommendations:     list[str]
    segmentation_score:  int
    total_services:      int
    cde_services:        int
    # NON_COMPLIANT only
    high_nc_count:       int
    medium_nc_count:     int
    low_count:           int
    # NEEDS_REVIEW (broken out so callers can surface them separately)
    needs_review_count:  int
    accepted_risk_count: int

    # Convenience aggregates
    @property
    def high_count(self) -> int:
        """HIGH violations of any status (for backward-compat display)."""
        return sum(
            1 for v in self.violations if v.severity == Severity.HIGH
        )

    @property
    def medium_count(self) -> int:
        return sum(
            1 for v in self.violations if v.severity == Severity.MEDIUM
        )


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

class InputValidationError(ValueError):
    """Raised when a security-group file fails schema validation."""


_REQUIRED_SG_FIELDS   = {"id", "name", "service", "environment"}
_REQUIRED_RULE_FIELDS  = {"protocol", "port"}
_VALID_ENVIRONMENTS    = {"CDE", "non-CDE"}


def validate_security_groups(sgs: list[dict]) -> list[str]:
    """
    Validate SG records. Returns a list of warning strings for recoverable
    issues (e.g. missing optional fields). Raises InputValidationError for
    unrecoverable problems (duplicate IDs, invalid environment values).
    """
    warnings: list[str] = []
    ids_seen: set[str]  = set()

    for i, sg in enumerate(sgs):
        loc    = f"security_groups[{i}]"
        sg_id  = sg.get("id", f"<index {i}>")
        missing = _REQUIRED_SG_FIELDS - sg.keys()

        if missing:
            raise InputValidationError(
                f"{loc} (id={sg_id}): missing required fields: {sorted(missing)}"
            )
        if sg_id in ids_seen:
            raise InputValidationError(
                f"{loc}: duplicate security group id '{sg_id}'"
            )
        ids_seen.add(sg_id)

        env = sg.get("environment", "")
        if env not in _VALID_ENVIRONMENTS:
            raise InputValidationError(
                f"{loc} (id={sg_id}): 'environment' must be one of "
                f"{sorted(_VALID_ENVIRONMENTS)}, got '{env}'"
            )

        for direction in ("inbound_rules", "outbound_rules"):
            for j, rule in enumerate(sg.get(direction, [])):
                rloc    = f"{loc}.{direction}[{j}]"
                missing_r = _REQUIRED_RULE_FIELDS - rule.keys()
                if missing_r:
                    warnings.append(
                        f"{rloc}: missing fields {sorted(missing_r)} — rule will be skipped"
                    )
                port = rule.get("port")
                if port is not None and not isinstance(port, int):
                    warnings.append(
                        f"{rloc}: 'port' should be an integer, got {type(port).__name__} — rule may behave unexpectedly"
                    )

    return warnings


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------

class RuleEngine:
    """
    Loads rule definitions from rules_config.json and exposes them as
    typed accessors. Decouples all detection metadata from Python source.

    Extending compliance coverage = adding a JSON entry. No code change needed
    for metadata (pci_req, iso27001_ref, severity, description_template, etc.).
    """

    def __init__(self, config_path: str | Path) -> None:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
        self._thresholds: dict[str, Any] = raw.get("thresholds", {})
        self._rules: list[dict]           = [
            r for r in raw.get("rules", []) if r.get("enabled", True)
        ]
        self._index: dict[str, dict]      = {r["id"]: r for r in self._rules}
        logger.debug(
            "RuleEngine: loaded %d enabled rule(s) from %s",
            len(self._rules), config_path,
        )

    # ── Threshold accessors (typed, not raw dict lookups in callers) ──────────

    @property
    def broad_prefix_max(self) -> int:
        return int(self._thresholds.get("broad_cidr_prefix_max", 8))

    @property
    def sensitive_ports(self) -> frozenset[int]:
        return frozenset(int(p) for p in self._thresholds.get("sensitive_ports", []))

    @property
    def admin_ports(self) -> frozenset[int]:
        return frozenset(int(p) for p in self._thresholds.get("admin_ports", []))

    # ── Rule access ───────────────────────────────────────────────────────────

    def get(self, rule_id: str) -> dict:
        """Return the rule dict for rule_id. Raises KeyError if not found."""
        return self._index[rule_id]

    def all_rules(self) -> list[dict]:
        return list(self._rules)

    def is_enabled(self, rule_id: str) -> bool:
        return rule_id in self._index


# ---------------------------------------------------------------------------
# Graph builder
# ---------------------------------------------------------------------------

class GraphBuilder:
    """
    Constructs a directed adjacency graph from SG outbound rules.

    Nodes  : service names
    Edges  : (src_service, dst_service, port, protocol)

    The graph is used by TransitiveAnalyser to detect indirect access paths.
    It is keyed by service name (not sg-id) for O(1) BFS lookup.
    """

    # adj[service_name] → list of (dst_service, dst_env, port, protocol)
    adj: dict[str, list[tuple[str, str, Optional[int], str]]]

    def __init__(
        self,
        security_groups: list[dict],
        sg_by_id: dict[str, dict],
    ) -> None:
        self.adj = {}
        for sg in security_groups:
            svc = sg["service"]
            self.adj.setdefault(svc, [])
            for rule in sg.get("outbound_rules", []):
                if not _rule_has_required_fields(rule):
                    continue
                dst          = rule.get("destination", "")
                port         = rule.get("port")
                proto        = rule.get("protocol", "tcp")
                dst_svc, dst_env = resolve_endpoint(dst, sg_by_id)
                self.adj[svc].append((dst_svc, dst_env, port, proto))


# ---------------------------------------------------------------------------
# Transitive analyser
# ---------------------------------------------------------------------------

class TransitiveAnalyser:
    """
    BFS over the service graph to detect indirect non-CDE → CDE access paths.

    A path is flagged as RULE-G when:
      - The origin node is non-CDE
      - The terminal node is CDE
      - There is at least one intermediate hop (path length ≥ 3 nodes)
      - The (origin, terminal, port) triple is not already covered by a
        direct RULE-B finding (deduplication)

    Example path caught:
      analytics-dashboard (non-CDE)
        → api-gateway (non-CDE)
          → payment-api (CDE)     ← RULE-G fires here

    The intermediate service (api-gateway) may be a legitimate boundary
    component OR an unintended pivot point — the tool cannot decide without
    context, so the finding is NEEDS_REVIEW by default.
    """

    def __init__(
        self,
        graph: GraphBuilder,
        svc_env_map: dict[str, str],   # service_name → environment
        max_hops: int = 3,
    ) -> None:
        self._graph      = graph
        self._svc_env    = svc_env_map
        self._max_hops   = max_hops

    def find_indirect_paths(
        self,
        direct_violation_pairs: set[tuple[str, str, Optional[int]]],
    ) -> list[tuple[str, str, Optional[int], list[str]]]:
        """
        Returns list of (src_service, cde_dst_service, port, full_path).
        Results are deduplicated by (src, dst, port).
        """
        found:   set[tuple[str, str, Optional[int]]]              = set()
        results: list[tuple[str, str, Optional[int], list[str]]]  = []

        non_cde_origins = [
            svc for svc, env in self._svc_env.items() if env == "non-CDE"
        ]

        for origin in non_cde_origins:
            # BFS state: (current_node, path_so_far, port_inherited_from_first_edge)
            queue: deque[tuple[str, list[str], Optional[int]]] = deque()
            queue.append((origin, [origin], None))
            # Track depth per node to avoid revisiting at greater depth
            visited: dict[str, int] = {origin: 0}

            while queue:
                node, path, port_ctx = queue.popleft()
                depth = len(path) - 1

                if depth >= self._max_hops:
                    continue

                for (dst_svc, dst_env, edge_port, _proto) in self._graph.adj.get(node, []):
                    effective_port = edge_port if edge_port is not None else port_ctx
                    new_path       = path + [dst_svc]

                    if dst_env == "CDE" and len(path) > 1:
                        # Multi-hop path found
                        key = (origin, dst_svc, effective_port)
                        if key not in direct_violation_pairs and key not in found:
                            found.add(key)
                            results.append((origin, dst_svc, effective_port, new_path))
                        # Don't traverse further into CDE
                        continue

                    # Continue BFS through non-CDE intermediates
                    if dst_env != "CDE":
                        prev_depth = visited.get(dst_svc, self._max_hops + 1)
                        if depth + 1 < prev_depth:
                            visited[dst_svc] = depth + 1
                            queue.append((dst_svc, new_path, effective_port))

        return results


# ---------------------------------------------------------------------------
# Pure helpers (module-level, tested directly)
# ---------------------------------------------------------------------------

def is_broad_cidr(value: str, threshold: int = 8) -> bool:
    """
    Return True when value is 0.0.0.0/0 or any CIDR with prefix ≤ threshold.
    Non-CIDR strings return False (not broad; likely an sg-id).
    """
    if value == "0.0.0.0/0":
        return True
    try:
        return ipaddress.ip_network(value, strict=False).prefixlen <= threshold
    except ValueError:
        return False


def is_cidr(value: str) -> bool:
    """Return True if value is a valid CIDR notation string."""
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def resolve_endpoint(ref: str, sg_by_id: dict[str, dict]) -> tuple[str, str]:
    """
    Resolve a source/destination string to (service_name, environment).

    Resolution order:
      1. "0.0.0.0/0"  → ("INTERNET", "external")
      2. Valid CIDR   → (f"CIDR {ref}", "internal-cidr")
      3. Known sg-id  → (sg["service"], sg["environment"])
      4. Fallback     → (ref, "unknown")
    """
    if ref == "0.0.0.0/0":
        return "INTERNET", "external"
    if is_cidr(ref):
        return f"CIDR {ref}", "internal-cidr"
    sg = sg_by_id.get(ref)
    if sg:
        return sg["service"], sg["environment"]
    return ref, "unknown"


# ---------------------------------------------------------------------------
# Core validator
# ---------------------------------------------------------------------------

class PCISegmentationValidator:
    """
    Public API. Orchestrates input validation, rule-engine loading,
    direct violation detection, transitive path analysis, scoring,
    service compliance mapping, and recommendation generation.

    Parameters
    ----------
    justifications      : list of dicts from justifications.json
    rules_config_path   : path to rules_config.json
    redact_ips          : if True, CIDR strings are replaced with
                          '<redacted-cidr>' in all output fields
    max_hops            : BFS depth cap for transitive analysis (default 3)
    """

    def __init__(
        self,
        justifications: list[dict],
        rules_config_path: str | Path = "data/rules_config.json",
        redact_ips: bool = False,
        max_hops: int = 3,
    ) -> None:
        self._engine     = RuleEngine(rules_config_path)
        self._redact_ips = redact_ips
        self._max_hops   = max_hops
        self._counter    = 0

        # Justification index: (src_service, dst_service, port|None) → dict
        self._jtf: dict[tuple, dict] = {}
        for j in justifications:
            port = j.get("port")
            # Index with and without port so port=None acts as a wildcard
            self._jtf[(j["source_service"], j["destination_service"], port)] = j
            self._jtf[(j["source_service"], j["destination_service"], None)]  = j

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def validate(self, security_groups: list[dict]) -> ValidationResult:
        """
        Full validation pipeline:
          1. Input schema validation (raises InputValidationError on hard failures)
          2. Direct violation detection — RULE-A through RULE-F
          3. Transitive path analysis — RULE-G (BFS)
          4. Scoring
          5. Service compliance map
          6. Prioritised recommendations
        """
        # 1 — schema validation
        schema_warnings = validate_security_groups(security_groups)
        for w in schema_warnings:
            logger.warning("Schema: %s", w)

        # Build lookup maps used throughout
        sg_by_id:  dict[str, dict] = {sg["id"]: sg for sg in security_groups}
        svc_env:   dict[str, str]  = {sg["service"]: sg["environment"] for sg in security_groups}

        violations: list[Violation] = []

        # 2 — direct detection
        for sg in security_groups:
            svc    = sg["service"]
            env    = sg["environment"]
            is_cde = (env == "CDE")

            for rule in sg.get("inbound_rules", []):
                if _rule_has_required_fields(rule):
                    violations += self._check_inbound(svc, env, is_cde, rule, sg_by_id)

            for rule in sg.get("outbound_rules", []):
                if _rule_has_required_fields(rule):
                    violations += self._check_outbound(svc, env, is_cde, rule, sg_by_id)

        # 3 — transitive analysis
        graph   = GraphBuilder(security_groups, sg_by_id)
        analyser = TransitiveAnalyser(graph, svc_env, self._max_hops)
        direct_pairs: set[tuple[str, str, Optional[int]]] = {
            (v.source_service, v.destination_service, v.port)
            for v in violations
            if v.rule_code == "RULE-B"
        }
        for src, dst, port, path in analyser.find_indirect_paths(direct_pairs):
            src_env = svc_env.get(src, "unknown")
            dst_env = svc_env.get(dst, "unknown")
            violations.append(
                self._make_transitive(src, src_env, dst, dst_env, port, path)
            )

        # 4–6
        svc_compliance  = self._build_compliance(security_groups, violations)
        score           = self._compute_score(violations)
        recommendations = self._build_recommendations(violations, svc_compliance)

        cde_count = sum(1 for sg in security_groups if sg["environment"] == "CDE")

        return ValidationResult(
            violations=violations,
            service_compliance=svc_compliance,
            recommendations=recommendations,
            segmentation_score=score,
            total_services=len(security_groups),
            cde_services=cde_count,
            high_nc_count=sum(
                1 for v in violations
                if v.severity == Severity.HIGH
                and v.status == ViolationStatus.NON_COMPLIANT
            ),
            medium_nc_count=sum(
                1 for v in violations
                if v.severity == Severity.MEDIUM
                and v.status == ViolationStatus.NON_COMPLIANT
            ),
            low_count=sum(1 for v in violations if v.severity == Severity.LOW),
            needs_review_count=sum(
                1 for v in violations if v.status == ViolationStatus.NEEDS_REVIEW
            ),
            accepted_risk_count=sum(
                1 for v in violations if v.status == ViolationStatus.ACCEPTED_RISK
            ),
        )

    # ------------------------------------------------------------------
    # Violation factory helpers
    # ------------------------------------------------------------------

    def _next_id(self) -> str:
        self._counter += 1
        return f"VIO-{self._counter:04d}"

    def _jtf_for(
        self, src: str, dst: str, port: Optional[int]
    ) -> Optional[dict]:
        return (
            self._jtf.get((src, dst, port))
            or self._jtf.get((src, dst, None))
        )

    def _redact(self, value: str) -> str:
        """Replace CIDR/IP strings with a placeholder when privacy mode is on."""
        if not self._redact_ips:
            return value
        if value == "0.0.0.0/0" or is_cidr(value) or value.startswith("CIDR "):
            return "<redacted-cidr>"
        return value

    def _resolve_status(
        self, rule: dict, jtf: Optional[dict]
    ) -> ViolationStatus:
        """
        Map rule policy + justification availability to a ViolationStatus.

        Decision matrix:
          can_be_justified=False → always NON_COMPLIANT (jtf ignored)
          jtf found              → ACCEPTED_RISK
          default_status set     → use that value (e.g. NEEDS_REVIEW)
          fallback               → NON_COMPLIANT
        """
        if not rule.get("can_be_justified", True):
            return ViolationStatus.NON_COMPLIANT
        if jtf:
            return ViolationStatus.ACCEPTED_RISK
        default = rule.get("default_status", "NON_COMPLIANT")
        try:
            return ViolationStatus(default)
        except ValueError:
            logger.warning(
                "Rule %s has unknown default_status '%s', defaulting to NON_COMPLIANT",
                rule.get("id"), default,
            )
            return ViolationStatus.NON_COMPLIANT

    def _render_template(self, template: str, **kwargs: Any) -> str:
        """
        Safe template rendering. Unknown placeholders are left intact
        rather than raising a KeyError, so a misconfigured rules_config.json
        produces a degraded message rather than a crash.
        """
        try:
            return template.format(**kwargs)
        except KeyError as exc:
            logger.warning("Template placeholder %s missing in rule config", exc)
            return template

    def _make(
        self,
        *,
        rule_id:  str,
        src_svc:  str,
        src_env:  str,
        dst_svc:  str,
        dst_env:  str,
        port:     Optional[int],
        protocol: str,
        raw_src:  str,    # original source string before redaction (for rule_detail)
        jtf:      Optional[dict] = None,
        path:     Optional[list[str]] = None,
    ) -> Violation:
        rule   = self._engine.get(rule_id)
        status = self._resolve_status(rule, jtf)
        fmt    = dict(
            src          = self._redact(src_svc),
            dst          = self._redact(dst_svc),
            port         = port if port is not None else "—",
            path         = " → ".join(self._redact(s) for s in (path or [])),
            intermediate = self._redact(path[1]) if path and len(path) > 2 else "",
        )
        return Violation(
            violation_id        = self._next_id(),
            rule_code           = rule_id,
            rule_name           = rule["name"],
            severity            = Severity(rule["severity"]),
            status              = status,
            source_service      = self._redact(src_svc),
            source_env          = src_env,
            destination_service = self._redact(dst_svc),
            destination_env     = dst_env,
            port                = port,
            protocol            = protocol,
            rule_detail         = self._redact(raw_src),
            description         = self._render_template(rule["description_template"], **fmt),
            pci_req             = rule["pci_req"],
            iso27001_ref        = rule["iso27001_ref"],
            remediation         = self._render_template(rule["remediation_template"], **fmt),
            justification_id    = jtf["id"] if jtf else None,
            access_path         = path,
        )

    def _make_transitive(
        self,
        src:     str,
        src_env: str,
        dst:     str,
        dst_env: str,
        port:    Optional[int],
        path:    list[str],
    ) -> Violation:
        rule   = self._engine.get("RULE-G")
        jtf    = self._jtf_for(src, dst, port)
        status = self._resolve_status(rule, jtf)
        fmt    = dict(
            src          = self._redact(src),
            dst          = self._redact(dst),
            port         = port if port is not None else "—",
            path         = " → ".join(self._redact(s) for s in path),
            intermediate = self._redact(path[1]) if len(path) > 2 else self._redact(path[-1]),
        )
        return Violation(
            violation_id        = self._next_id(),
            rule_code           = "RULE-G",
            rule_name           = rule["name"],
            severity            = Severity(rule["severity"]),
            status              = status,
            source_service      = self._redact(src),
            source_env          = src_env,
            destination_service = self._redact(dst),
            destination_env     = dst_env,
            port                = port,
            protocol            = "tcp",
            rule_detail         = f"transitive: {' → '.join(path)}",
            description         = self._render_template(rule["description_template"], **fmt),
            pci_req             = rule["pci_req"],
            iso27001_ref        = rule["iso27001_ref"],
            remediation         = self._render_template(rule["remediation_template"], **fmt),
            justification_id    = jtf["id"] if jtf else None,
            access_path         = path,
        )

    # ------------------------------------------------------------------
    # Detection rules
    # ------------------------------------------------------------------

    def _check_inbound(
        self,
        svc:    str,
        env:    str,
        is_cde: bool,
        rule:   dict,
        sg_by_id: dict[str, dict],
    ) -> list[Violation]:
        found:    list[Violation] = []
        src       = rule.get("source", "")
        port      = rule.get("port")
        protocol  = rule.get("protocol", "tcp")
        src_svc, src_env = resolve_endpoint(src, sg_by_id)

        threshold  = self._engine.broad_prefix_max
        sens_ports = self._engine.sensitive_ports
        adm_ports  = self._engine.admin_ports
        broad      = is_broad_cidr(src, threshold)
        cross      = src_env in ("non-CDE", "external", "internal-cidr") and is_cde

        # RULE-A: admin port + broad source on a CDE host
        if is_cde and port in adm_ports and broad:
            jtf = self._jtf_for(src_svc, svc, port)
            found.append(self._make(
                rule_id="RULE-A",
                src_svc=src_svc, src_env=src_env,
                dst_svc=svc,     dst_env=env,
                port=port, protocol=protocol,
                raw_src=src, jtf=jtf,
            ))

        # RULE-B: non-CDE → CDE on a sensitive DB/cache port (direct)
        if cross and port in sens_ports:
            jtf = self._jtf_for(src_svc, svc, port)
            found.append(self._make(
                rule_id="RULE-B",
                src_svc=src_svc, src_env=src_env,
                dst_svc=svc,     dst_env=env,
                port=port, protocol=protocol,
                raw_src=src, jtf=jtf,
            ))

        # RULE-C: CDE accepts broad inbound (non-admin, non-sensitive)
        if is_cde and broad and port not in adm_ports and port not in sens_ports:
            jtf = self._jtf_for(src_svc, svc, port)
            found.append(self._make(
                rule_id="RULE-C",
                src_svc=src_svc, src_env=src_env,
                dst_svc=svc,     dst_env=env,
                port=port, protocol=protocol,
                raw_src=src, jtf=jtf,
            ))

        # RULE-D: undocumented cross-boundary (non-sensitive, specific source)
        if cross and port not in sens_ports and port not in adm_ports and not broad:
            jtf = self._jtf_for(src_svc, svc, port)
            if not jtf:
                found.append(self._make(
                    rule_id="RULE-D",
                    src_svc=src_svc, src_env=src_env,
                    dst_svc=svc,     dst_env=env,
                    port=port, protocol=protocol,
                    raw_src=src,
                ))

        return found

    def _check_outbound(
        self,
        svc:    str,
        env:    str,
        is_cde: bool,
        rule:   dict,
        sg_by_id: dict[str, dict],
    ) -> list[Violation]:
        # Req 1.3.4 governs what leaves the CDE; non-CDE outbound is out of scope
        if not is_cde:
            return []

        found:    list[Violation] = []
        dst       = rule.get("destination", "")
        port      = rule.get("port")
        protocol  = rule.get("protocol", "tcp")
        dst_svc, dst_env = resolve_endpoint(dst, sg_by_id)

        threshold  = self._engine.broad_prefix_max
        sens_ports = self._engine.sensitive_ports

        # RULE-E: CDE outbound on sensitive port to broad CIDR
        if port in sens_ports and is_broad_cidr(dst, threshold):
            jtf = self._jtf_for(svc, dst_svc, port)
            found.append(self._make(
                rule_id="RULE-E",
                src_svc=svc,                              src_env=env,
                dst_svc=f"BROAD:{self._redact(dst)}",     dst_env="any",
                port=port, protocol=protocol,
                raw_src=dst, jtf=jtf,
            ))

        # RULE-F: CDE outbound on sensitive port directly to a non-CDE service
        if port in sens_ports and dst_env == "non-CDE":
            jtf = self._jtf_for(svc, dst_svc, port)
            found.append(self._make(
                rule_id="RULE-F",
                src_svc=svc,     src_env=env,
                dst_svc=dst_svc, dst_env=dst_env,
                port=port, protocol=protocol,
                raw_src=dst, jtf=jtf,
            ))

        return found

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    _PENALTIES: dict[tuple[Severity, ViolationStatus], int] = {
        (Severity.HIGH,   ViolationStatus.NON_COMPLIANT): 20,
        (Severity.HIGH,   ViolationStatus.NEEDS_REVIEW):  10,
        (Severity.HIGH,   ViolationStatus.ACCEPTED_RISK):  5,
        (Severity.MEDIUM, ViolationStatus.NON_COMPLIANT): 10,
        (Severity.MEDIUM, ViolationStatus.NEEDS_REVIEW):   5,
        (Severity.MEDIUM, ViolationStatus.ACCEPTED_RISK):  2,
        (Severity.LOW,    ViolationStatus.NON_COMPLIANT):  1,
        (Severity.LOW,    ViolationStatus.NEEDS_REVIEW):   1,
        (Severity.LOW,    ViolationStatus.ACCEPTED_RISK):  1,
    }

    def _compute_score(self, violations: list[Violation]) -> int:
        """
        Score 0–100. Penalties documented in README.md and DESIGN_DECISIONS.md.
        Floor: 0 (never negative regardless of violation count).
        """
        score = 100
        for v in violations:
            score -= self._PENALTIES.get((v.severity, v.status), 0)
        return max(0, score)

    # ------------------------------------------------------------------
    # Service compliance map
    # ------------------------------------------------------------------

    def _build_compliance(
        self,
        security_groups: list[dict],
        violations: list[Violation],
    ) -> dict[str, ServiceCompliance]:
        result: dict[str, ServiceCompliance] = {
            sg["service"]: ServiceCompliance(
                service     = sg["service"],
                environment = sg["environment"],
                tier        = sg.get("tier", "unknown"),
                tags        = sg.get("tags", []),
                is_isolated = True,
            )
            for sg in security_groups
        }
        # Mark services involved in actionable findings as not isolated
        for v in violations:
            if v.status in (ViolationStatus.NON_COMPLIANT, ViolationStatus.NEEDS_REVIEW):
                for svc in (v.source_service, v.destination_service):
                    if svc in result:
                        result[svc].is_isolated = False
                        if v.violation_id not in result[svc].violation_ids:
                            result[svc].violation_ids.append(v.violation_id)
        return result

    # ------------------------------------------------------------------
    # Recommendations
    # ------------------------------------------------------------------

    def _build_recommendations(
        self,
        violations: list[Violation],
        svc_compliance: dict[str, ServiceCompliance],
    ) -> list[str]:
        recs: list[str] = []

        high_nc    = [v for v in violations
                      if v.severity == Severity.HIGH
                      and v.status  == ViolationStatus.NON_COMPLIANT]
        med_nc     = [v for v in violations
                      if v.severity == Severity.MEDIUM
                      and v.status  == ViolationStatus.NON_COMPLIANT]
        needs_rev  = [v for v in violations if v.status == ViolationStatus.NEEDS_REVIEW]
        accepted   = [v for v in violations if v.status == ViolationStatus.ACCEPTED_RISK]
        transitive = [v for v in violations if v.rule_code == "RULE-G"]

        if high_nc:
            recs.append(
                f"[CRITICAL — resolve before QSA assessment] "
                f"{len(high_nc)} HIGH non-compliant violation(s) detected. "
                f"A QSA cannot certify PCI DSS compliance while these findings remain open."
            )
            db_viols = [v for v in high_nc if v.rule_code == "RULE-B"]
            if db_viols:
                affected = sorted({v.destination_service for v in db_viols})
                recs.append(
                    f"[ARCHITECTURE — highest single impact] {len(db_viols)} non-CDE "
                    f"service(s) have direct database-port access to CDE data store(s): "
                    f"{', '.join(affected)}. "
                    f"Introduce a CDE-side data access API (REST or GraphQL) that enforces "
                    f"authentication, authorisation, and column-level masking. "
                    f"This single fix eliminates more HIGH violations than any other change."
                )
            admin_viols = [v for v in high_nc if v.rule_code == "RULE-A"]
            if admin_viols:
                recs.append(
                    f"[IMMEDIATE] {len(admin_viols)} CDE host(s) expose admin port(s) "
                    f"to the internet. Restrict inbound SSH/RDP to the VPN security group. "
                    f"Consider AWS Systems Manager Session Manager to eliminate inbound "
                    f"admin ports entirely."
                )

        if transitive:
            paths = [
                " → ".join(v.access_path)
                for v in transitive
                if v.access_path
            ][:3]   # show up to 3 examples in the recommendation
            examples = "; ".join(paths)
            recs.append(
                f"[TRANSITIVE PATHS — human review required] "
                f"{len(transitive)} indirect access path(s) detected where a non-CDE "
                f"service can reach a CDE service through one or more hops. "
                f"Example path(s): {examples}. "
                f"Determine whether each intermediate service is a legitimate boundary "
                f"component (document it) or an unintended pivot point (restrict it)."
            )

        if needs_rev:
            recs.append(
                f"[NEEDS REVIEW — human judgment required] "
                f"{len(needs_rev)} finding(s) could not be auto-classified. "
                f"These typically involve public-facing CDE endpoints or non-CDE push flows "
                f"where the tool cannot verify compensating controls. "
                f"Each must be reviewed by a compliance officer before the QSA assessment."
            )

        if med_nc:
            undoc = [v for v in med_nc if v.rule_code == "RULE-D"]
            broad = [v for v in med_nc if v.rule_code == "RULE-C"]
            if undoc:
                recs.append(
                    f"[DOCUMENTATION] {len(undoc)} cross-boundary flow(s) lack a documented "
                    f"justification. Add a justification entry (business reason, compensating "
                    f"controls, CISO approval, review date) or remove the rule. "
                    f"Undocumented NSC rules are a PCI DSS Req 1.2.1 finding."
                )
            if broad:
                recs.append(
                    f"[HARDENING] {len(broad)} CDE service(s) accept inbound from overly "
                    f"broad CIDR ranges. Tighten each rule to a specific security group. "
                    f"For public endpoints, document compensating controls in the justification register."
                )

        if accepted:
            recs.append(
                f"[ACCEPTED RISKS — schedule review] {len(accepted)} violation(s) classified "
                f"as accepted risk. Verify each entry has a review date within 12 months and "
                f"that compensating controls remain in effect. Stale entries revert to findings."
            )

        if not violations:
            recs.append(
                "No violations detected. CDE boundary appears properly segmented. "
                "Re-run after every infrastructure change and on a weekly schedule."
            )

        recs.append(
            "[PROCESS] Integrate this tool into CI/CD using --fail-on-high to prevent "
            "HIGH violations from reaching production. Run weekly and after every "
            "security group change."
        )
        return recs


# ---------------------------------------------------------------------------
# Private utilities
# ---------------------------------------------------------------------------

def _rule_has_required_fields(rule: dict) -> bool:
    return "port" in rule and "protocol" in rule
