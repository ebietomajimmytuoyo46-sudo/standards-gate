"""Types shared by the loaders, the rules and the reports."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

Json = dict[str, Any]


class InputError(Exception):
    """The input cannot be trusted, so no verdict is possible."""


class Level(StrEnum):
    BLOCK = "block"
    WARN = "warn"
    OFF = "off"


class _Unknown:
    """A value Terraform only learns during apply."""

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()


@dataclass(frozen=True)
class Problem:
    message: str
    # False when the plan does not contain enough to decide. Never treated as a pass.
    certain: bool = True


@dataclass(frozen=True)
class PlannedChange:
    """One resource in a Terraform plan."""

    address: str
    type: str
    actions: tuple[str, ...]
    after: Json
    after_unknown: Json

    @property
    def target(self) -> str:
        return self.address

    @property
    def writes(self) -> bool:
        return "create" in self.actions or "update" in self.actions

    @property
    def destroys(self) -> bool:
        return "delete" in self.actions

    def get(self, key: str) -> Any:
        """The planned value, None if unset, or UNKNOWN if decided during apply."""
        # For nested blocks Terraform repeats the structure here, so only True means unknown.
        if self.after_unknown.get(key) is True:
            return UNKNOWN
        return self.after.get(key)


@dataclass(frozen=True)
class Manifest:
    """One Kubernetes object."""

    source: str
    kind: str
    namespace: str
    name: str
    body: Json
    # Every object in the same run, for rules that need to look at more than one.
    siblings: tuple[Manifest, ...] = field(default=(), repr=False, compare=False)

    @property
    def target(self) -> str:
        return "/".join(p for p in (self.kind, self.namespace, self.name) if p)


Check = Callable[[Any, Json], Iterator[Problem]]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    why: str
    fix: str
    scope: str
    check: Check
    level: Level = Level.BLOCK
    options: Json = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    rule: Rule
    target: str
    source: str
    message: str
    level: Level
    certain: bool = True
    waived_by: str | None = None

    @property
    def blocks(self) -> bool:
        return self.level is Level.BLOCK and self.waived_by is None
