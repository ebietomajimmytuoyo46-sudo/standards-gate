# standards-gate

Checks Terraform plans and Kubernetes manifests against a team's written standards, before anything is deployed.

Standards that live in a document get forgotten. Here, each standard is one rule that carries its own reason and its own fix, and the [written handbook](docs/standards.md) is generated from the rules. The two cannot drift apart.

```console
$ standards-gate check --manifests examples/kubernetes
BLOCKED: 6 blocking problems, 1 warning in 1 object

K8S001  Declare CPU and memory
  [BLOCK] Deployment/shop/checkout: container app has no memory limit, memory request
  Fix: Set requests from measured use, and a memory limit above the normal peak.

K8S002  Prove readiness before taking traffic
  [BLOCK] Deployment/shop/checkout: container app has no readiness probe
  Fix: Add a readinessProbe for an endpoint that answers only when the service can work.

K8S003  Pin image versions
  [BLOCK] Deployment/shop/checkout: container app uses registry.example.com:5000/shop/checkout, which can change
  Fix: Use a version tag, or better, a digest.

K8S004  Run with the least privilege
  [BLOCK] Deployment/shop/checkout: container app may gain more privileges
  [BLOCK] Deployment/shop/checkout: container app may run as root
  Fix: Set runAsNonRoot: true and allowPrivilegeEscalation: false. Drop host access.

K8S006  Keep secrets out of manifests
  [BLOCK] Deployment/shop/checkout: container app sets DB_PASSWORD as plain text
  Fix: Read it from a secret store, such as External Secrets, then rotate it.

K8S005  Run more than one replica
  [WARN] Deployment/shop/checkout: replicas is 1, the standard is at least 2
  Fix: Raise replicas, or the autoscaler's minReplicas.
```

## Install

Python 3.11+ is required. The only runtime dependency is PyYAML, and the tool never uses the network, so it also works offline.

From a copy of this repository:

```sh
pip install .
```

## Use

For Terraform, check the plan and not the source. The plan has the final values, after modules, variables and defaults:

```sh
terraform plan -out=plan.tfplan
terraform show -json plan.tfplan > plan.json
standards-gate check --plan plan.json
```

A plan can contain secrets. Do not upload `plan.json` as a public build artifact.

For Kubernetes, pass files or folders. Render Helm charts first:

```sh
helm template my-app ./chart > rendered.yaml
standards-gate check --manifests rendered.yaml
```

| Exit code | Meaning |
| --- | --- |
| 0 | Passed. There may be warnings. |
| 1 | Blocked by at least one standard |
| 2 | The input could not be read, so there is no verdict |

`--format markdown` suits a pull request summary, and `--format json` suits other tools.

## Adapt it to your team

Pass a file with `--standards`. Rules you leave out keep their defaults.

```yaml
rules:
  TF002:
    level: block                  # block, warn or off
    tags: [owner, environment]
  K8S005: off

waivers:
  - rule: TF001
    target: aws_db_instance.legacy
    reason: Replaced by Aurora. Restore tested on 3 June.
    owner: jane
    expires: 2026-07-31
```

## Design choices

- **Unknown is not a pass.** Some values exist only after `apply`. The tool reports these as `CHECK BY HAND`, and does not assume they are fine.
- **It fails closed.** A misspelled rule name, an empty folder or a plan that failed part-way is an error. A gate that silently checks nothing is worse than no gate.
- **Waivers expire.** Each needs a reason, an owner and an end date within 180 days, and covers one resource. Old ones are listed for clean-up.
- **Secrets are not repeated.** A finding names the variable that holds a secret, never its value.

## Known limits

- It covers common AWS and Azure resources, not all of them. A resource with no rule passes.
- It reads one plan at a time, so it cannot see what other Terraform states contain.
- The secret check goes by variable names. Use it next to a secret scanner, not in place of one.
- For large rule sets or many teams, consider Open Policy Agent. This tool is for teams that want standards they can read and change in an afternoon.

## Develop

```sh
pip install -e ".[dev]"
ruff check . && mypy && pytest
```

To add a standard, write a check function in `src/standards_gate/rules/`, add its `Rule`, then run `standards-gate handbook > docs/standards.md`.
