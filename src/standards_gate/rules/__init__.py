"""Every rule, in the order it is reported."""

from standards_gate.model import Rule
from standards_gate.rules import kubernetes, terraform

RULES: dict[str, Rule] = {r.id: r for r in (*terraform.RULES, *kubernetes.RULES)}
