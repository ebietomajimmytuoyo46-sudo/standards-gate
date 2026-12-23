import pytest

from tests.build import hits, manifest, run, workload


@pytest.mark.parametrize(
    "kind", ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"]
)
def test_a_good_workload_passes(kind):
    assert run(workload(kind)).findings == ()


@pytest.mark.parametrize("kind", ["Deployment", "CronJob", "Pod"])
def test_containers_are_found_in_every_kind_of_workload(kind):
    assert hits(workload(kind, container={"image": "web"}), rule="K8S003")


def test_a_limit_also_counts_as_a_request():
    only_limits = {"resources": {"limits": {"cpu": "1", "memory": "1Gi"}}}
    assert not hits(workload(container=only_limits), rule="K8S001")
    (finding,) = hits(workload(container={"resources": None}), rule="K8S001")
    assert "memory limit, cpu request, memory request" in finding.message


def test_jobs_do_not_need_readiness_probes():
    assert hits(workload(container={"readinessProbe": None}), rule="K8S002")
    assert not hits(workload("Job", container={"readinessProbe": None}), rule="K8S002")


@pytest.mark.parametrize(
    ("image", "bad"),
    [
        ("web", True),
        ("web:latest", True),
        ("registry.test:5000/web", True),
        ("registry.test:5000/web:1.0", False),
        ("web@sha256:" + "a" * 64, False),
    ],
)
def test_image_pinning(image, bad):
    assert bool(hits(workload(container={"image": image}), rule="K8S003")) is bad


def test_a_container_can_override_a_safe_pod_setting():
    pod = {"securityContext": {"runAsNonRoot": True}}
    inherits = {"securityContext": {"allowPrivilegeEscalation": False}}
    overrides = {"securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": False}}
    assert not hits(workload(container=inherits, **pod), rule="K8S004")
    assert hits(workload(container=overrides, **pod), rule="K8S004")


def test_access_to_the_node():
    volumes = [{"name": "root", "hostPath": {"path": "/"}}]
    found = hits(workload(hostNetwork=True, volumes=volumes), rule="K8S004")
    assert len(found) == 2


def test_init_containers_are_checked_too():
    init = {"name": "setup", "image": "web:latest", "securityContext": {"privileged": True}}
    found = run(workload(initContainers=[init])).findings
    assert {f.rule.id for f in found} == {"K8S001", "K8S003", "K8S004"}


def autoscaler(minimum, name="web"):
    ref = {"kind": "Deployment", "name": name}
    return manifest("HorizontalPodAutoscaler", spec={"scaleTargetRef": ref, "minReplicas": minimum})


def test_the_autoscaler_decides_the_replica_count():
    assert hits(workload(replicas=1), rule="K8S005")
    assert not hits(workload(replicas=1), autoscaler(2), rule="K8S005")
    assert hits(workload(replicas=3), autoscaler(1), rule="K8S005")
    assert hits(workload(replicas=1), autoscaler(2, name="other"), rule="K8S005")
    assert not hits(workload(replicas=0), rule="K8S005")


def test_secret_values_are_reported_but_never_repeated():
    env = [{"name": "DB_PASSWORD", "value": "hunter2"}]
    secret = manifest("Secret", stringData={"token": "hunter2"})
    result = run(workload(container={"env": env}), secret)
    found = [f for f in result.findings if f.rule.id == "K8S006"]
    assert len(found) == 2
    assert "hunter2" not in repr([f.message for f in found])


@pytest.mark.parametrize(
    "env",
    [
        {"name": "TOKEN_URL", "value": "https://login.test"},
        {"name": "SECRET_NAME", "value": "db"},
        {"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "p"}}},
        {"name": "DB_PASSWORD", "value": ""},
    ],
)
def test_references_to_secrets_are_fine(env):
    assert not hits(workload(container={"env": [env]}), rule="K8S006")
