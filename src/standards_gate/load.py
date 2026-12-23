"""Read plans and manifests. Anything unreadable is an error, never an empty result."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import yaml

from standards_gate.model import InputError, Json, Manifest, PlannedChange


def plan(path: Path) -> list[PlannedChange]:
    """Read the output of `terraform show -json <planfile>`."""
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise InputError(f"{path}: not readable as JSON: {exc}") from exc
    if not isinstance(document, dict) or "planned_values" not in document:
        raise InputError(f"{path}: not a plan. Create it with: terraform show -json plan.tfplan")
    if document.get("errored"):
        raise InputError(f"{path}: this plan failed part-way, so it is incomplete")

    changes = []
    for item in document.get("resource_changes") or []:
        change = item["change"]
        if item.get("mode") != "managed":
            continue
        unknown = change.get("after_unknown")
        changes.append(
            PlannedChange(
                address=item["address"],
                type=item["type"],
                actions=tuple(change["actions"]),
                after=change.get("after") or {},
                after_unknown=unknown if isinstance(unknown, dict) else {},
            )
        )
    return changes


def _files(paths: Iterable[Path]) -> Iterator[Path]:
    for path in paths:
        if path.is_dir():
            found = sorted(p for p in path.rglob("*") if p.suffix in (".yaml", ".yml"))
            if not found:
                raise InputError(f"{path}: no YAML files found")
            yield from found
        elif path.is_file():
            yield path
        else:
            raise InputError(f"{path}: no such file or directory")


def _objects(document: Any, source: str) -> Iterator[Json]:
    if document is None:
        return
    if not isinstance(document, dict) or not {"apiVersion", "kind"} <= document.keys():
        raise InputError(f"{source}: contains a document that is not a Kubernetes object")
    if document["kind"] == "List":
        for item in document.get("items") or []:
            yield from _objects(item, source)
    else:
        yield document


def manifests(paths: Iterable[Path]) -> list[Manifest]:
    found = []
    for path in _files(paths):
        source = path.as_posix()
        try:
            documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8-sig")))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            hint = " Render Helm charts first: helm template ..." if "{{" in str(exc) else ""
            raise InputError(f"{source}: not readable as YAML: {exc}{hint}") from exc
        for document in documents:
            for body in _objects(document, source):
                meta = body.get("metadata") or {}
                found.append(
                    Manifest(
                        source=source,
                        kind=body["kind"],
                        namespace=meta.get("namespace", ""),
                        name=meta.get("name") or meta.get("generateName", "unnamed"),
                        body=body,
                    )
                )
    everything = tuple(found)
    return [replace(m, siblings=everything) for m in found]
