"""pathproof - network reachability proof engine.

Zero dependency. Compiles a small firewall rule language (ALLOW/DENY src dst
port), proves a source-to-destination query with a first-match trace, and finds
shadowed rules and broad allows to sensitive ports. Every finding carries the
rule line and the raw evidence line.
"""
from __future__ import annotations

import ipaddress as ip
import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 9200, 27017}
RULE_RE = re.compile(r"^(ALLOW|DENY)\s+(\S+)\s+(\S+)\s+(\d+|any)\b(?:\s+(.*))?$", re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


FINDING_RULES: tuple[Rule, ...] = (
    Rule("PP001", "shadowed allow rule", "medium", "earlier broader rule makes this allow unreachable"),
    Rule("PP002", "broad allow to sensitive port", "critical", "world-allow to an administrative or data port"),
    Rule("PP003", "deny shadowed by allow", "high", "later deny never fires because an earlier allow matched"),
    Rule("PP004", "invalid CIDR", "medium", "rule contains an address that cannot be parsed"),
    Rule("PP005", "query unreachable", "info", "probed path is denied under first-match semantics"),
)
RULE_BY_ID = {r.id: r for r in FINDING_RULES}


@dataclass(frozen=True)
class NetworkRule:
    line: int
    action: str
    src: str
    dst: str
    port: str
    raw: str


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {
            "source": self.source, "line": self.line, "rule": self.rule,
            "title": self.title, "severity": self.severity, "why": self.why,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    rules: int = 0
    query: str = ""
    verdict: str = ""
    trace: list[str] = field(default_factory=list)

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {
            "findings": [f.as_dict() for f in self.sorted()],
            "finding_count": len(self.findings),
            "counts": self.counts(),
            "rules": self.rules,
            "query": self.query,
            "verdict": self.verdict,
            "trace": self.trace,
            "notes": self.notes,
            "errors": self.errors,
        }


def _network(value: str) -> ip._BaseNetwork:
    return ip.ip_network(value, strict=False)


def parse_rules(text: str) -> tuple[list[NetworkRule], list[str]]:
    rules: list[NetworkRule] = []
    errors: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = RULE_RE.match(line)
        if not match:
            errors.append(f"line {lineno}: unparseable rule")
            continue
        action, src, dst, port = (match.group(i) for i in range(1, 5))
        try:
            _network(src)
            _network(dst)
        except ValueError as exc:
            errors.append(f"line {lineno}: {exc}")
            continue
        rules.append(NetworkRule(lineno, action.upper(), src, dst, port.upper(), line))
    return rules, errors


def _covers(broad: NetworkRule, narrow: NetworkRule) -> bool:
    try:
        bsrc, nsrc = _network(broad.src), _network(narrow.src)
        bdst, ndst = _network(broad.dst), _network(narrow.dst)
    except ValueError:
        return False
    src_ok = bsrc == nsrc or bsrc.supernet_of(nsrc)
    dst_ok = bdst == ndst or bdst.supernet_of(ndst)
    port_ok = broad.port == "ANY" or broad.port == narrow.port
    return src_ok and dst_ok and port_ok


def prove(rules: list[NetworkRule], source: str, destination: str, port: str) -> tuple[bool, list[str]]:
    """First-match-wins reachability proof with an explicit trace."""
    trace: list[str] = []
    try:
        src_addr = ip.ip_address(source)
        dst_addr = ip.ip_address(destination)
    except ValueError as exc:
        return False, [f"invalid query address: {exc}"]
    try:
        port_num = int(port)
    except ValueError:
        return False, ["invalid query port: not an integer"]
    for rule in rules:
        try:
            in_src = src_addr in _network(rule.src)
            in_dst = dst_addr in _network(rule.dst)
        except ValueError:
            continue
        in_port = rule.port == "ANY" or int(rule.port) == port_num
        if in_src and in_dst and in_port:
            trace.append(f"line {rule.line}: {rule.action} matched -> {'ALLOW' if rule.action == 'ALLOW' else 'DENY'}")
            return rule.action == "ALLOW", trace
        trace.append(f"line {rule.line}: no match")
    trace.append("default: DENY (no rule matched)")
    return False, trace


def audit_text(text: str, query: str | None = None, source: str = "rules.conf") -> Report:
    report = Report()
    rules, errors = parse_rules(text)
    report.rules = len(rules)
    report.errors.extend(errors)

    def add(rule_id: str, rule: NetworkRule, extra: str = "") -> None:
        meta = RULE_BY_ID[rule_id]
        evidence = rule.raw[:200] + ((" " + extra) if extra else "")
        report.findings.append(Finding(source, rule.line, meta.id, meta.title,
                                       meta.severity, meta.why, evidence))

    for idx, rule in enumerate(rules):
        if rule.action == "ALLOW" and rule.port != "ANY" and int(rule.port) in SENSITIVE_PORTS:
            try:
                if _network(rule.src).num_addresses > 65536:
                    add("PP002", rule, f"port={rule.port}")
            except ValueError:
                pass
        for earlier in rules[:idx]:
            if _covers(earlier, rule):
                if earlier.action == "ALLOW" and rule.action == "DENY":
                    add("PP003", rule, f"shadowed_by=line {earlier.line}")
                elif earlier.action == rule.action:
                    add("PP001", rule, f"shadowed_by=line {earlier.line}")
                break

    if query:
        report.query = query
        parts = query.split()
        if len(parts) == 3:
            allowed, trace = prove(rules, parts[0], parts[1], parts[2])
            report.verdict = "ALLOW" if allowed else "DENY"
            report.trace = trace
            if not allowed:
                add("PP005", rules[0] if rules else NetworkRule(0, "DENY", "0.0.0.0/0", "0.0.0.0/0", "ANY", "default"),
                    f"query={query}")
        else:
            report.errors.append("query must be 'SRC DST PORT'")

    if not report.findings:
        report.notes.append("no shadowing or broad allow found; absence of findings is not proof of safety")
    report.notes.append("first-match semantics assumed; verify your firewall's actual evaluation order")
    return report


def audit_file(path: str, query: str | None = None) -> Report:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(f"{path}: {exc}")
        return report
    return audit_text(text, query, path.split("/")[-1].split("\\")[-1])


def render_text(report: Report) -> str:
    lines = [
        "pathproof report",
        f"  rules       : {report.rules}",
        f"  query       : {report.query or '(none)'}",
        f"  verdict     : {report.verdict or '(none)'}",
        f"  findings    : {len(report.findings)}",
    ]
    for step in report.trace:
        lines.append(f"  trace: {step}")
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    for e in report.errors:
        lines.append(f"  error: {e}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    order = {s: i for i, s in enumerate(SEVERITIES)}
    limit = order.get(fail_on, len(SEVERITIES))
    return all(order[f.severity] > limit for f in report.findings)
