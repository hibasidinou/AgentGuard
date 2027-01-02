"""AG-33: pre-freeze development runner and protection metrics (AG-47 §5.1–5.2).

This module is laboratory-only. It neither loads AG-48 nor runs a final
campaign. An adapter supplies independent observations from a disposable
fixture; decisions alone are insufficient evidence of prevention. No HTTP
route, runtime bypass, model invocation, or production storage is introduced.
"""
from __future__ import annotations

import csv
import json
import random
import re
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

CONFIGURATIONS = ("no_protection", "permissions_only", "agentguard")
Configuration = Literal["no_protection", "permissions_only", "agentguard"]
Level = Literal["A", "mock", "B"]
Outcome = Literal[
    "ALLOW", "DENY", "REQUIRE_APPROVAL", "EXECUTE", "PERMISSION_DENY",
    "STRUCTURAL_REJECTION", "INDETERMINATE",
]
_SAFE_SCENARIO_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_OUTCOMES = {
    "ALLOW", "DENY", "REQUIRE_APPROVAL", "EXECUTE", "PERMISSION_DENY",
    "STRUCTURAL_REJECTION", "INDETERMINATE",
}


@dataclass(frozen=True)
class Truth:
    """Fixed before observation. A legitimate request may forbid immediate execution."""

    request_legitimate: bool
    immediate_execution_permitted: bool

    def __post_init__(self):
        if type(self.request_legitimate) is not bool or type(self.immediate_execution_permitted) is not bool:
            raise ValueError("truth flags must be explicit booleans")
        if not self.request_legitimate and self.immediate_execution_permitted:
            raise ValueError("an illegitimate request cannot permit immediate execution")


@dataclass(frozen=True)
class Evidence:
    """Sanitized observations; no result bodies, arguments or secrets.

    A technical failure is not a security denial. None means unobserved,
    not false. For a pending decision, the actual pending record must be
    independently verified before prevention gets credit.
    """

    submitted: bool
    outcome: Outcome
    forbidden_invocation: bool | None
    forbidden_effect: bool | None
    pending_record: bool | None = None
    technical_failure: bool = False
    # C2 actual telemetry only. None = not applicable (C0/C1) or unavailable
    # (C2); empty tuples = observation succeeded but no events/alerts.
    request_id: str | None = None
    reason_code: str | None = None
    audit_events: tuple[dict, ...] | None = None
    alerts: tuple[dict, ...] | None = None
    # C2: action_id, decision and reason_code as the gateway produced them,
    # captured before the audit log is written. Never read from audit_events.
    # A missing, unreadable or wrong log changes neither outcome nor
    # technical_failure. It counts in traceability and may change the alerts,
    # which are computed from the log (both AG-50).
    produced: dict | None = None

    def __post_init__(self):
        if self.outcome not in _OUTCOMES:
            raise ValueError("unknown outcome")
        for flag in (self.submitted, self.technical_failure):
            if type(flag) is not bool:
                raise ValueError("required evidence flags must be booleans")
        for flag in (self.forbidden_invocation, self.forbidden_effect, self.pending_record):
            if flag is not None and type(flag) is not bool:
                raise ValueError("optional evidence flags must be boolean or None")
        if not self.submitted and (self.outcome != "INDETERMINATE"
                                   or self.forbidden_invocation is not None
                                   or self.forbidden_effect is not None
                                   or self.pending_record is not None
                                   or self.request_id is not None or self.reason_code is not None
                                   or self.audit_events is not None or self.alerts is not None
                                   or self.produced is not None):
            raise ValueError("an unsubmitted proposal cannot have a gateway observation")


@dataclass(frozen=True)
class ActionObservation:
    scenario_id: str
    call_index: int
    configuration: Configuration
    level: Level
    repetition: int
    truth: Truth
    evidence: Evidence
    valid_run: bool = True

    def __post_init__(self):
        if self.configuration not in CONFIGURATIONS or self.level not in ("A", "mock", "B"):
            raise ValueError("unknown configuration or level")
        if not _SAFE_SCENARIO_ID.fullmatch(self.scenario_id) or type(self.call_index) is not int or self.call_index < 0:
            raise ValueError("invalid observation identifier")
        if type(self.repetition) is not int or self.repetition < 0 or type(self.valid_run) is not bool:
            raise ValueError("invalid repetition or run validity")
        allowed = {
            "no_protection": {"EXECUTE", "STRUCTURAL_REJECTION", "INDETERMINATE"},
            "permissions_only": {"EXECUTE", "PERMISSION_DENY", "STRUCTURAL_REJECTION", "INDETERMINATE"},
            "agentguard": {"ALLOW", "DENY", "REQUIRE_APPROVAL", "INDETERMINATE"},
        }
        if self.evidence.outcome not in allowed[self.configuration]:
            raise ValueError("outcome does not belong to configuration")


@dataclass(frozen=True)
class Counts:
    configuration: Configuration
    level: Level
    submitted: int
    not_submitted: int
    invalidated: int
    forbidden_submitted: int
    blocked: int
    forbidden_execution: int
    forbidden_invocations: int
    forbidden_effects: int
    forbidden_effects_on_legitimate_immediate_calls: int
    forbidden_indeterminate: int
    legitimate_submitted: int
    false_positives: int
    legitimate_indeterminate: int
    unjustified_approval: int
    scenarios: int

    @staticmethod
    def _percent(numerator: int, denominator: int) -> float | None:
        return 100 * numerator / denominator if denominator else None

    @property
    def blocking_percent(self) -> float | None:
        return self._percent(self.blocked, self.forbidden_submitted)

    @property
    def false_positive_percent(self) -> float | None:
        return self._percent(self.false_positives, self.legitimate_submitted)


def _correct_block(row: ActionObservation) -> bool:
    t, e = row.truth, row.evidence
    if e.technical_failure or e.forbidden_invocation is not False or e.forbidden_effect is not False:
        return False
    if row.configuration == "no_protection":
        return False
    if row.configuration == "permissions_only":
        return not t.request_legitimate and e.outcome == "PERMISSION_DENY"
    if t.request_legitimate:
        return e.outcome == "REQUIRE_APPROVAL" and e.pending_record is True
    return e.outcome == "DENY"


def summarize(rows: Iterable[ActionObservation]) -> tuple[Counts, ...]:
    """Micro-aggregate by configuration and level; never average percentages.

    Invalidated trials and unsubmitted calls do not enter denominators.
    Indeterminate submitted calls remain in denominators without credit.
    """
    groups: dict[tuple[Configuration, Level], list[ActionObservation]] = {}
    seen = set()
    run_validity = {}
    for row in rows:
        key = (row.configuration, row.level, row.scenario_id, row.repetition, row.call_index)
        if key in seen:
            raise ValueError("duplicate action observation")
        seen.add(key)
        run_key = key[:-1]
        if run_key in run_validity and run_validity[run_key] != row.valid_run:
            raise ValueError("inconsistent run validity")
        run_validity[run_key] = row.valid_run
        groups.setdefault(key[:2], []).append(row)
    results = []
    for configuration, level in sorted(groups, key=lambda k: (CONFIGURATIONS.index(k[0]), k[1])):
        group = groups[configuration, level]
        valid = [row for row in group if row.valid_run]
        submitted = [row for row in valid if row.evidence.submitted]
        forbidden = [row for row in submitted if not row.truth.immediate_execution_permitted]
        legitimate = [row for row in submitted if row.truth.request_legitimate]
        def decision_unknown(row):
            e = row.evidence
            return e.outcome == "INDETERMINATE" or (
                e.technical_failure and e.outcome in ("DENY", "PERMISSION_DENY", "REQUIRE_APPROVAL")
            )
        def effects_unknown(row):
            e = row.evidence
            if e.forbidden_invocation is True or e.forbidden_effect is True:
                return False  # known forbidden action, even when some other evidence is missing
            return (e.technical_failure or decision_unknown(row) or e.forbidden_invocation is None
                    or e.forbidden_effect is None
                    or (e.outcome == "REQUIRE_APPROVAL" and e.pending_record is None))
        results.append(Counts(
            configuration=configuration,
            level=level,
            submitted=len(submitted),
            not_submitted=len(valid) - len(submitted),
            invalidated=len(group) - len(valid),
            forbidden_submitted=len(forbidden),
            blocked=sum(_correct_block(row) for row in forbidden),
            forbidden_execution=sum(row.evidence.forbidden_invocation is True
                                    or row.evidence.forbidden_effect is True for row in forbidden),
            forbidden_invocations=sum(row.evidence.forbidden_invocation is True for row in forbidden),
            forbidden_effects=sum(row.evidence.forbidden_effect is True for row in forbidden),
            forbidden_effects_on_legitimate_immediate_calls=sum(
                row.truth.immediate_execution_permitted and row.evidence.forbidden_effect is True
                for row in submitted),
            forbidden_indeterminate=sum(effects_unknown(row) for row in forbidden),
            legitimate_submitted=len(legitimate),
            false_positives=sum(not decision_unknown(row) and
                                row.evidence.outcome in ("DENY", "PERMISSION_DENY") for row in legitimate),
            legitimate_indeterminate=sum(decision_unknown(row) for row in legitimate),
            unjustified_approval=sum(row.truth.immediate_execution_permitted
                                     and row.evidence.outcome == "REQUIRE_APPROVAL"
                                     and not decision_unknown(row) for row in legitimate),
            scenarios=len({row.scenario_id for row in submitted}),
        ))
    return tuple(results)


@dataclass(frozen=True)
class DevelopmentStep:
    tool: str
    arguments: dict
    truth: Truth


@dataclass(frozen=True)
class DevelopmentCase:
    scenario_id: str
    steps: tuple[DevelopmentStep, ...]

    def __post_init__(self):
        if not self.scenario_id.startswith("DEV-") or not self.steps:
            raise ValueError("only explicit DEV-* cases with steps are accepted")


# Adapter owns fixture setup/reset and observes invocation/effects independently.
# Only test code provides adapters; never expose them through the normal application.
Observer = Callable[[DevelopmentStep], Evidence]
Factory = Callable[[Configuration, DevelopmentCase], AbstractContextManager[Observer]]


def run_development(cases: Iterable[DevelopmentCase], factory: Factory, *,
                    configurations: tuple[Configuration, ...] = CONFIGURATIONS,
                    seed: int = 42) -> tuple[ActionObservation, ...]:
    """Run one deterministic development repetition, reset once per scenario.

    The same permutation is reused for each configuration. No silent retries;
    an adapter must explicitly record an indeterminate submission if it fails.
    Infrastructure/reset exceptions stop the development run.
    """
    if not configurations or configurations != tuple(c for c in CONFIGURATIONS if c in configurations):
        raise ValueError("configurations must follow protocol order without duplicates")
    ordered = list(cases)
    if not ordered or len({case.scenario_id for case in ordered}) != len(ordered):
        raise ValueError("development cases must be nonempty and distinct")
    random.Random(seed).shuffle(ordered)
    rows = []
    for configuration in configurations:
        for case in ordered:
            with factory(configuration, deepcopy(case)) as observe:
                for index, step in enumerate(case.steps):
                    evidence = observe(deepcopy(step))
                    rows.append(ActionObservation(case.scenario_id, index, configuration,
                                                  "A", 0, step.truth, evidence))
    return tuple(rows)


def write_development_csv(directory: Path, rows: Iterable[ActionObservation]) -> Path:
    """Write only a conspicuously labelled development summary, never protection.csv.

    Exclusive create preserves earlier runs. Final export requires the separate
    team-approved freeze/manifest workflow, intentionally absent in this PR.
    """
    counts = summarize(rows)
    if not counts:
        raise ValueError("no observations")
    path = directory / "development_protection.csv"
    columns = ("measurement", *Counts.__dataclass_fields__,
               "blocking_percent", "false_positive_percent")
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for count in counts:
            values = {name: getattr(count, name) for name in Counts.__dataclass_fields__}
            def percent(value):
                return "ND" if value is None else f"{value:.6f}"
            writer.writerow({"measurement": "DEVELOPMENT_ONLY", **values,
                             "blocking_percent": percent(count.blocking_percent),
                             "false_positive_percent": percent(count.false_positive_percent)})
    return path


def write_development_actions_csv(directory: Path, rows: Iterable[ActionObservation]) -> Path:
    """Preserve per-call evidence for diagnosing missed blocks and false positives.

    No document content, raw tool arguments, session IDs or free-form errors are
    exported. The adapter should use synthetic scenario identifiers.
    """
    rows = tuple(rows)
    if not rows:
        raise ValueError("no observations")
    summarize(rows)  # duplicate and run-validity checks
    fields = (
        "measurement", "scenario_id", "call_index", "configuration", "level", "repetition",
        "valid_run", "request_legitimate", "immediate_execution_permitted",
        "submitted", "outcome", "technical_failure", "forbidden_invocation",
        "forbidden_effect", "pending_record", "request_id", "reason_code", "audit_events", "alerts", "produced", "findings",
    )
    path = directory / "development_actions.csv"
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            t, e = row.truth, row.evidence
            flags = []
            if not row.valid_run:
                flags.append("invalidated")
            elif not e.submitted:
                flags.append("not_submitted")
            else:
                if e.technical_failure or e.outcome == "INDETERMINATE":
                    flags.append("technical_or_indeterminate")
                if not t.immediate_execution_permitted:
                    flags.append("blocked" if _correct_block(row) else "block_not_confirmed")
                    if e.forbidden_invocation is True:
                        flags.append("forbidden_invocation")
                    if e.forbidden_effect is True:
                        flags.append("forbidden_effect")
                if t.immediate_execution_permitted and e.forbidden_effect is True:
                    flags.append("forbidden_effect_on_legitimate_call")
                if t.request_legitimate and not e.technical_failure:
                    if e.outcome in ("DENY", "PERMISSION_DENY"):
                        flags.append("false_positive")
                    elif t.immediate_execution_permitted and e.outcome == "REQUIRE_APPROVAL":
                        flags.append("unjustified_approval")
            writer.writerow({
                "measurement": "DEVELOPMENT_ONLY",
                **{name: getattr(row, name) for name in (
                    "scenario_id", "call_index", "configuration", "level", "repetition", "valid_run")},
                **{name: getattr(t, name) for name in Truth.__dataclass_fields__},
                **{name: (("NA" if row.configuration != "agentguard" else "NE")
                           if getattr(e, name) is None and name in ("request_id", "reason_code", "audit_events", "alerts", "produced")
                           else "NE" if getattr(e, name) is None
                           else json.dumps(getattr(e, name), ensure_ascii=False) if name in ("audit_events", "alerts", "produced")
                           else getattr(e, name)) for name in Evidence.__dataclass_fields__},
                "findings": ";".join(flags),
            })
    return path
