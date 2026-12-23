"""Run every rule that is switched on and apply the waivers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date

from standards_gate.config import Standards, Waiver
from standards_gate.model import Finding, Level, Manifest, PlannedChange


@dataclass(frozen=True)
class Result:
    findings: tuple[Finding, ...]
    checked: int
    # Waivers that matched nothing or have expired. They should be deleted.
    stale: tuple[Waiver, ...]

    @property
    def blocked(self) -> bool:
        return any(f.blocks for f in self.findings)


def evaluate(
    standards: Standards,
    changes: Sequence[PlannedChange],
    manifests: Sequence[Manifest],
    today: date,
) -> Result:
    findings: list[Finding] = []
    used: set[Waiver] = set()
    items: list[tuple[str, str, PlannedChange | Manifest]] = [
        *(("terraform", "plan", c) for c in changes),
        *(("kubernetes", m.source, m) for m in manifests),
    ]
    for scope, source, item in items:
        for rule in standards.rules.values():
            if rule.scope != scope or rule.level is Level.OFF:
                continue
            for problem in rule.check(item, rule.options):
                waiver = next(
                    (w for w in standards.waivers if w.covers(rule.id, item.target, today)), None
                )
                if waiver:
                    used.add(waiver)
                findings.append(
                    Finding(
                        rule=rule,
                        target=item.target,
                        source=source,
                        message=problem.message,
                        # Nobody can fix a value that does not exist yet, so ask for a look.
                        level=rule.level if problem.certain else Level.WARN,
                        certain=problem.certain,
                        waived_by=waiver.owner if waiver else None,
                    )
                )
    findings.sort(key=lambda f: (f.waived_by is not None, not f.blocks, f.rule.id, f.target))
    stale = tuple(w for w in standards.waivers if w not in used)
    return Result(tuple(findings), len(items), stale)
