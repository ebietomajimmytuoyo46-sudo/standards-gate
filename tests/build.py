"""Builders, so that each test shows only what it is about."""

from datetime import date

from standards_gate.config import Standards
from standards_gate.engine import evaluate
from standards_gate.model import Manifest, PlannedChange

TODAY = date(2026, 6, 1)


def change(type_, actions=("create",), unknown=None, **after):
    return PlannedChange(f"{type_}.x", type_, tuple(actions), after, unknown or {})


def workload(kind="Deployment", name="web", container=None, replicas=3, **pod):
    """A workload that meets every standard, except for what the test changes."""
    good = {
        "name": "app",
        "image": "example.test/web:1.2.3",
        "resources": {"requests": {"cpu": "100m"}, "limits": {"memory": "128Mi"}},
        "readinessProbe": {},
        "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True},
    }
    good.update(container or {})
    good = {k: v for k, v in good.items() if v is not None}
    pod_spec = {"containers": [good], **pod}
    spec = {"replicas": replicas, "template": {"spec": pod_spec}}
    if kind == "Pod":
        spec = pod_spec
    if kind == "CronJob":
        spec = {"jobTemplate": {"spec": {"template": {"spec": pod_spec}}}}
    return manifest(kind, name, spec=spec)


def manifest(kind, name="x", namespace="shop", **body):
    return Manifest("m.yaml", kind, namespace, name, body)


def run(*items, standards=None, today=TODAY):
    items = list(items)
    found = tuple(i for i in items if isinstance(i, Manifest))
    found = tuple(
        Manifest(m.source, m.kind, m.namespace, m.name, m.body, siblings=found) for m in found
    )
    changes = [i for i in items if isinstance(i, PlannedChange)]
    return evaluate(standards or Standards(), changes, found, today)


def hits(*items, rule):
    return [f for f in run(*items).findings if f.rule.id == rule]
