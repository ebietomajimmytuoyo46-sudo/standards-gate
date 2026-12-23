"""Standards for Kubernetes manifests."""

from __future__ import annotations

import re
from collections.abc import Iterator

from standards_gate.model import Json, Level, Manifest, Problem, Rule

SERVERS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}
SECRET_NAME = re.compile(r"passw(or)?d|secret|token|api_?key|private_?key|credential", re.I)
# Names such as TOKEN_URL or SECRET_NAME say where a secret is. They do not hold one.
POINTER_NAME = re.compile(r"(_|^)(url|uri|name|path|file|ttl|expiry|endpoint|issuer)$", re.I)


def pod_spec(manifest: Manifest) -> Json | None:
    spec = manifest.body.get("spec") or {}
    if manifest.kind == "Pod":
        return dict(spec)
    if manifest.kind == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    elif manifest.kind not in SERVERS | {"Job"}:
        return None
    return (spec.get("template") or {}).get("spec") or {}


def _containers(spec: Json) -> Iterator[Json]:
    yield from spec.get("initContainers") or []
    yield from spec.get("containers") or []


def resources(manifest: Manifest, options: Json) -> Iterator[Problem]:
    for c in _containers(pod_spec(manifest) or {}):
        declared = c.get("resources") or {}
        limits, requests = declared.get("limits") or {}, declared.get("requests") or {}
        missing = [] if "memory" in limits else ["memory limit"]
        # Kubernetes copies a limit into a missing request.
        missing += [f"{r} request" for r in ("cpu", "memory") if r not in {*requests, *limits}]
        if missing:
            yield Problem(f"container {c['name']} has no {', '.join(missing)}")


def readiness(manifest: Manifest, options: Json) -> Iterator[Problem]:
    if manifest.kind not in SERVERS:
        return
    for c in (pod_spec(manifest) or {}).get("containers") or []:
        if "readinessProbe" not in c:
            yield Problem(f"container {c['name']} has no readiness probe")


def pinned_images(manifest: Manifest, options: Json) -> Iterator[Problem]:
    for c in _containers(pod_spec(manifest) or {}):
        image = str(c.get("image", ""))
        if "@sha256:" in image:
            continue
        # A colon before the last slash is a registry port, not a tag.
        _, _, tag = image.rsplit("/", 1)[-1].partition(":")
        if tag in ("", "latest"):
            yield Problem(f"container {c['name']} uses {image or 'no image'}, which can change")


def least_privilege(manifest: Manifest, options: Json) -> Iterator[Problem]:
    spec = pod_spec(manifest)
    if spec is None:
        return
    shared = [k for k in ("hostNetwork", "hostPID", "hostIPC") if spec.get(k)]
    if shared:
        yield Problem(f"shares the node's namespaces: {', '.join(shared)}")
    for volume in spec.get("volumes") or []:
        if "hostPath" in volume:
            yield Problem(f"volume {volume['name']} mounts a path from the node")
    pod_level = spec.get("securityContext") or {}
    for c in _containers(spec):
        own = c.get("securityContext") or {}
        if own.get("privileged"):
            yield Problem(f"container {c['name']} is privileged")
        if own.get("allowPrivilegeEscalation") is not False:
            yield Problem(f"container {c['name']} may gain more privileges")
        # The container's own setting wins over the pod's.
        if own.get("runAsNonRoot", pod_level.get("runAsNonRoot")) is not True:
            yield Problem(f"container {c['name']} may run as root")


def replicas(manifest: Manifest, options: Json) -> Iterator[Problem]:
    if manifest.kind not in ("Deployment", "StatefulSet"):
        return
    wanted = options["minimum"]
    for other in manifest.siblings:
        spec = other.body.get("spec") or {}
        scaled = spec.get("scaleTargetRef") or {}
        if (
            other.kind == "HorizontalPodAutoscaler"
            and other.namespace == manifest.namespace
            and (scaled.get("kind"), scaled.get("name")) == (manifest.kind, manifest.name)
        ):
            count, source = spec.get("minReplicas", 1), "autoscaler minimum"
            break
    else:
        count, source = (manifest.body.get("spec") or {}).get("replicas", 1), "replicas"
    # Zero is a deliberate stop, not a fragile service.
    if 0 < count < wanted:
        yield Problem(f"{source} is {count}, the standard is at least {wanted}")


def plain_secrets(manifest: Manifest, options: Json) -> Iterator[Problem]:
    # Values are never put in a message: reports end up in CI logs.
    if manifest.kind == "Secret":
        keys = sorted(
            {*(manifest.body.get("data") or {}), *(manifest.body.get("stringData") or {})}
        )
        if keys:
            yield Problem(f"secret values are stored in this file: {', '.join(keys)}")
    for c in _containers(pod_spec(manifest) or {}):
        for env in c.get("env") or []:
            name = env["name"]
            if env.get("value") and SECRET_NAME.search(name) and not POINTER_NAME.search(name):
                yield Problem(f"container {c['name']} sets {name} as plain text")


RULES = (
    Rule(
        id="K8S001",
        title="Declare CPU and memory",
        why="The scheduler places pods by their requests. Without a memory limit, one leak can "
        "take down every pod on the node.",
        fix="Set requests from measured use, and a memory limit above the normal peak.",
        scope="kubernetes",
        check=resources,
    ),
    Rule(
        id="K8S002",
        title="Prove readiness before taking traffic",
        why="Without a readiness probe, a rollout sends requests to pods that are still starting.",
        fix="Add a readinessProbe for an endpoint that answers only when the service can work.",
        scope="kubernetes",
        check=readiness,
    ),
    Rule(
        id="K8S003",
        title="Pin image versions",
        why="With a moving tag, two pods of one deployment can run different code, and a rollback "
        "may change nothing.",
        fix="Use a version tag, or better, a digest.",
        scope="kubernetes",
        check=pinned_images,
    ),
    Rule(
        id="K8S004",
        title="Run with the least privilege",
        why="A process that is root or can reach the node turns a bug in one app into a problem "
        "for the whole cluster.",
        fix="Set runAsNonRoot: true and allowPrivilegeEscalation: false. Drop host access.",
        scope="kubernetes",
        check=least_privilege,
    ),
    Rule(
        id="K8S005",
        title="Run more than one replica",
        why="With one replica, every node upgrade is an outage.",
        fix="Raise replicas, or the autoscaler's minReplicas.",
        scope="kubernetes",
        check=replicas,
        level=Level.WARN,
        options={"minimum": 2},
    ),
    Rule(
        id="K8S006",
        title="Keep secrets out of manifests",
        why="Anything in git stays in its history and is visible to everyone with read access. "
        "Base64 is not encryption.",
        fix="Read it from a secret store, such as External Secrets, then rotate it.",
        scope="kubernetes",
        check=plain_secrets,
    ),
)
