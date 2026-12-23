"""The team's standards file: which rules apply, how strictly, and who has a waiver."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import yaml

from standards_gate.model import InputError, Json, Level, Rule
from standards_gate.rules import RULES

# A waiver is a loan, not a gift. Long ones are standards nobody admits to dropping.
MAX_WAIVER = timedelta(days=180)


@dataclass(frozen=True)
class Waiver:
    rule: str
    target: str
    reason: str
    owner: str
    expires: date

    def covers(self, rule: str, target: str, today: date) -> bool:
        return (self.rule, self.target) == (rule, target) and today <= self.expires


@dataclass(frozen=True)
class Standards:
    rules: dict[str, Rule] = field(default_factory=lambda: dict(RULES))
    waivers: tuple[Waiver, ...] = ()


def _known(section: Json, allowed: set[str], where: str) -> None:
    unknown = sorted(set(section) - allowed)
    if unknown:
        raise InputError(f"{where}: unknown key {', '.join(map(str, unknown))}")


def _rule(rule_id: str, settings: Any, where: str) -> Rule:
    """Apply one override. A misspelled name must fail, or it would switch a check off silently."""
    if rule_id not in RULES:
        raise InputError(f"{where}: unknown rule {rule_id}")
    rule = RULES[rule_id]
    if not isinstance(settings, dict):
        settings = {"level": settings}
    _known(settings, {"level", *rule.options}, f"{where}: {rule_id}")
    level = settings.get("level", rule.level)
    # YAML reads a bare `off` as false.
    level = "off" if level is False else level
    if level not in list(Level):
        raise InputError(f"{where}: {rule_id}: level must be {', '.join(Level)}")
    options = {}
    for key, default in rule.options.items():
        options[key] = settings.get(key, default)
        if type(options[key]) is not type(default):
            raise InputError(f"{where}: {rule_id}: {key} must be a {type(default).__name__}")
    return replace(rule, level=Level(level), options=options)


def _waiver(entry: Any, where: str, today: date) -> Waiver:
    fields = {"rule", "target", "reason", "owner", "expires"}
    if not isinstance(entry, dict) or set(entry) != fields or not all(entry.values()):
        raise InputError(f"{where}: every waiver needs {', '.join(sorted(fields))}")
    if entry["rule"] not in RULES:
        raise InputError(f"{where}: waiver for unknown rule {entry['rule']}")
    if type(entry["expires"]) is not date:
        raise InputError(f"{where}: waiver expiry must be a date such as 2030-01-31")
    if entry["expires"] - today > MAX_WAIVER:
        raise InputError(
            f"{where}: waiver for {entry['target']} runs for more than {MAX_WAIVER.days} days"
        )
    return Waiver(**entry)


def load(path: Path, today: date) -> Standards:
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise InputError(f"{path}: {exc}") from exc
    if not isinstance(document, dict):
        raise InputError(f"{path}: must be a mapping")
    _known(document, {"rules", "waivers"}, str(path))
    changed = {k: _rule(k, v, str(path)) for k, v in (document.get("rules") or {}).items()}
    waivers = tuple(_waiver(w, str(path), today) for w in document.get("waivers") or [])
    return Standards(RULES | changed, waivers)
