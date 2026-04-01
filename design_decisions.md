# Design Decisions

## 1. How I interpreted PCI DSS Requirement 1

PCI DSS v4.0 Requirement 1 mandates "network security controls" but is
intentionally implementation-agnostic. I operationalised it into seven
detection rules, each anchored to a specific sub-requirement. Rules are
defined in `data/rules_config.json` — the Python engine reads them at
runtime, so new rules require no code changes.

| Rule | Sub-requirement | What it detects |
|---|---|---|
| RULE-A | Req 1.3.1 | Admin port (22/3389) reachable from broad source on a CDE host |
| RULE-B | Req 1.3.2 | Non-CDE direct access to CDE on a sensitive DB/cache port |
| RULE-C | Req 1.3.1 | CDE service accepting inbound from broad CIDR (non-admin) |
| RULE-D | Req 1.2.1 | Cross-boundary flow with no documented justification |
| RULE-E | Req 1.3.4 | CDE outbound on sensitive port to broad CIDR |
| RULE-F | Req 1.3.4 | CDE outbound on sensitive port directly to a non-CDE service |
| RULE-G | Req 1.3.2 + 1.2.1 | Indirect (transitive) non-CDE→CDE path via BFS graph traversal |

The tool performs **static configuration analysis**: it evaluates what rules
*allow*, not observed traffic. This is the correct approach for a PCI DSS
Requirement 1 assessment — a QSA reviews the ruleset, not a flow sample.

---

## 2. Three violation statuses, not two

Most compliance tools binary-classify findings as compliant or non-compliant.
I added a third status — **NEEDS_REVIEW** — to handle cases where the tool
genuinely cannot make a defensible binary decision without human context:

| Status | Meaning | Example |
|---|---|---|
| `NON_COMPLIANT` | Clear violation; no justification possible | Non-CDE direct DB access (RULE-B) |
| `NEEDS_REVIEW` | Ambiguous; requires human judgment | CDE public endpoint (RULE-C), indirect path (RULE-G) |
| `ACCEPTED_RISK` | Violation with documented justification on file | Logging push flow (RULE-D + JTF-001) |

`NEEDS_REVIEW` findings receive a reduced penalty (−10 for HIGH, −5 for MEDIUM)
compared to `NON_COMPLIANT` (−20/−10), because they may turn out to be
intentional and controlled. They are still flagged in the QSA report with
a clear "human review required" label.

---

## 3. What I consider a "violation" vs. "acceptable risk"

### The hard line — always NON_COMPLIANT, cannot be justified

**RULE-B: Direct non-CDE → CDE database access.**
No compensating control changes the fundamental fact that a non-CDE process
has network-level capability to issue arbitrary queries against a CDE data store.
TLS, VPN, and SOC 2 certification of the non-CDE service are all transport-layer
or organisational controls — they do not remove the access capability.
`can_be_justified: false` is set in rules_config.json for this rule.
A justification entry will be loaded and displayed, but the status will
remain `NON_COMPLIANT`.

**RULE-A: Admin port exposed to the internet from a CDE host.**
Same rationale. An attacker who exploits an open SSH/RDP port on a CDE bastion
has direct shell access to the cardholder data environment. No compensating
control makes this acceptable during an assessment.

### Acceptable with documented justification

**RULE-C: CDE API exposed to 0.0.0.0/0 on port 443.**
PCI DSS v4.0 Req 1.3.1 allows public-facing CDE endpoints when compensating
controls are in place *and documented*. The tool defaults to `NEEDS_REVIEW`
because it cannot verify that a WAF policy is correctly configured, that
OAuth scopes are appropriately restricted, or that rate limiting is enforced
— those require active testing. The operator attests to the controls via a
justification entry; the attestation shifts accountability to the approver.
This is a deliberate choice to enforce the *documentation* requirement,
not to assert that the controls are insufficient.

**RULE-D: Non-CDE push-only flow to a CDE compliance service.**
A non-CDE logging service that *pushes* structured events to a CDE compliance
endpoint is fundamentally different from one that *reads* CDE data. The distinction
is directionality and scope of access: the logging service receives events,
it cannot query CDE systems. With a documented justification entry that names
the specific compensating controls (mTLS, SOC 2 Type II, push-only architecture,
WORM storage), this is classified as `ACCEPTED_RISK`.

---

## 4. How I addressed the specific ambiguities in the Tool 

### Ambiguity A: "Is a logging service connecting to a CDE database a violation?"

**My resolution:** Depends on the direction and data scope.

- **Push-only delivery** (non-CDE → CDE, port 443, structured events only):
  `NEEDS_REVIEW` by default → `ACCEPTED_RISK` with documented justification.
  The logging service is delivering events *to* the CDE, not reading from it.

- **Read access** (non-CDE querying CDE DB on port 5432):
  `HIGH / NON_COMPLIANT` unconditionally (RULE-B).
  The fact that the logging service is SOC 2 certified does not change that it
  can issue arbitrary SQL against a table containing encrypted PANs.

### Ambiguity B: "Is 0.0.0.0/0 on port 443 acceptable with WAF + OAuth + rate limiting?"

**My resolution:** `NEEDS_REVIEW` by default; `ACCEPTED_RISK` with a justification
entry that names the specific WAF policy, OAuth scope, and rate limit configuration.

The tool *cannot* verify these controls are correctly implemented — that requires
active testing (penetration test, QSA walkthrough). Flagging as `NEEDS_REVIEW`
enforces the documentation requirement without auto-failing a legitimately
architected public payment endpoint.

### Ambiguity C: Transitive access paths (indirect CDE exposure)

This ambiguity is not stated in the Tool but appears in the data: a non-CDE
service can reach a CDE service not directly, but through an intermediate hop
(e.g., analytics → api-gateway → payment-api). The tool detects these via BFS
graph traversal (RULE-G) and classifies them as `NEEDS_REVIEW` by default,
because the intermediate service may be a legitimate boundary component
(e.g., an API gateway that strips and validates all requests before forwarding).
A human must decide whether the intermediate node is a legitimate gateway
or an unintended pivot point.

---

## 5. Assumptions about scope

| Assumption | Rationale |
|---|---|
| Services tagged `environment: CDE` handle cardholder data | Tags are the authoritative classification source. The tool cannot infer environment from naming conventions — a service called "payment-utils" might not touch PANs. If the tag is wrong, the tool's output is wrong; this is a known limitation documented in README.md. |
| Services tagged `environment: non-CDE` have no legitimate need for CDE access unless justified | Default-deny posture matches Req 1.3.2's intent. |
| Internal CIDRs (10.0.0.0/8) on CDE inbound are still overly permissive | A misconfigured non-CDE host inside the same private network is a valid attack vector. "Internal" ≠ "trusted" in a CDE context. |
| Outbound from non-CDE services is not evaluated for Req 1.3.4 | Req 1.3.4 governs what *leaves the CDE*. Evaluating non-CDE outbound would generate noise without adding signal about CDE boundary integrity. |
| All common relational, document, key-value, and search ports are "sensitive" | Any protocol capable of carrying raw cardholder records is in scope. The list is configurable in rules_config.json without code changes. |
| Transitive path BFS is capped at 3 hops | Beyond 3 hops, paths become speculative and produce low-signal findings. The cap is configurable. |

---

## 6. Trade-offs

### Config-driven rules vs. hardcoded logic

Rules are defined in `data/rules_config.json`. Adding a new rule (e.g., detecting
CDE services that accept inbound from specific known-bad CIDRs) requires only
a new JSON object — no Python changes. The trade-off is that complex rule
logic (e.g., "flag only if port is in sensitive_ports AND source is non-CDE
AND destination tier is 'data'") is harder to express in JSON than in code.
For the current rule set, JSON is expressive enough; if rule logic becomes
more complex, a rule DSL or policy-as-code approach (e.g., OPA) would be appropriate.

### Static analysis vs. live traffic validation

The tool evaluates what rules *allow*, not observed traffic. This produces
zero false negatives on direct violations — a rule that allows access is
flagged whether or not a connection has ever been made. The trade-off is
false positives on rules that exist "just in case" and are never actually
used. In a PCI context, this is the correct trade-off: QSAs audit the ruleset,
and a rule that allows non-CDE access to a CDE DB is a finding regardless
of traffic logs.

### RULE-B cannot be justified

This is a deliberate policy choice. A QSA reviewing a justification entry
for "we accept the risk of non-CDE direct DB access" would immediately cite
it as a Req 1.3.2 finding — the standard does not permit this pattern to
be accepted via documentation alone. Making it unjustifiable in the tool
prevents teams from using the justification register to defer architectural
debt that must actually be fixed.

### AWS Security Groups prioritised over Kubernetes NetworkPolicies

SG rules are the ground truth for L3/L4 controls in AWS — enforced by the
hypervisor, not bypassable via application code, and the layer QSAs inspect.
NetworkPolicies add a control layer within the cluster but can be bypassed
via host networking and require CNI plugin support. I prioritised the layer
with the highest audit visibility and blast radius.

---

## 7. What I would add with more time

| Item | Effort | Impact |
|---|---|---|
| Live AWS API integration via `boto3` | Medium | Continuous monitoring; drift detection between runs |
| Terraform / CloudFormation parser | Medium | Shift-left: validate before `apply` in CI |
| Kubernetes NetworkPolicy support | Low | Same detection logic; only the loader changes |
| GCP Firewall Rules and Azure NSG | Medium | Multi-cloud without changing the core engine |
| TLS enforcement verification (`testssl.sh` wrapper) | High | Validates that port 443 rules actually enforce TLS |
| Historical score trend in SQLite | Low | Shows direction of travel; demonstrates programme maturity to QSA |
| Slack / PagerDuty webhook on new HIGH violations | Low | Real-time alerting on rule drift |
| OPA / Rego policy engine | High | More expressive rule logic; industry-standard policy-as-code |
| NIST CSF 2.0 and SOC 2 CC6.6 mapping | Low | Multi-framework output beyond PCI DSS + ISO 27001 |
