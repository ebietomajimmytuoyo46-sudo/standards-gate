"""Standards for Terraform plans on AWS and Azure."""

from __future__ import annotations

import json
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import Any

from standards_gate.model import UNKNOWN, Json, Level, PlannedChange, Problem, Rule

ANYWHERE = {"0.0.0.0/0", "::/0", "*", "internet", "any"}


def _items(value: Any) -> list[Any]:
    """Terraform writes a single nested block as a list, and an unset one as null."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def destroys_data(change: PlannedChange, options: Json) -> Iterator[Problem]:
    if change.destroys and any(fnmatchcase(change.type, t) for t in options["types"]):
        verb = "replaced" if "create" in change.actions else "destroyed"
        yield Problem(f"will be {verb}, and it holds data")


def required_tags(change: PlannedChange, options: Json) -> Iterator[Problem]:
    # tags_all includes the AWS provider's default_tags. Azure resources only have tags.
    keys = change.after.keys() | change.after_unknown.keys()
    key = next((k for k in ("tags_all", "tags") if k in keys), None)
    if not change.writes or key is None:
        return
    tags = change.get(key)
    if tags is UNKNOWN:
        yield Problem("tags are only known during apply", certain=False)
        return
    unknown = change.after_unknown.get(key)
    late = unknown if isinstance(unknown, dict) else {}
    missing = [t for t in options["tags"] if not (tags or {}).get(t) and not late.get(t)]
    if missing:
        yield Problem(f"missing tags: {', '.join(missing)}")


def _ports(entry: Json) -> tuple[int, int] | None:
    """The port range of a security rule, or None for every port."""
    if entry.get("from_port") is not None and entry.get("to_port") is not None:
        low, high = int(entry["from_port"]), int(entry["to_port"])
        # AWS writes "all ports" as protocol -1 with ports 0 to 0.
        everything = str(entry.get("protocol") or entry.get("ip_protocol")) in ("-1", "all")
        return None if everything or low < 0 else (low, high)
    text = str(entry.get("destination_port_range") or "")
    low_text, _, high_text = text.partition("-")
    if low_text.isdigit():
        return int(low_text), int(high_text or low_text)
    return None


def _open_rules(change: PlannedChange) -> Iterator[Json]:
    """Every inbound rule that this resource defines, as one flat shape per rule."""
    after = change.after
    match change.type:
        case "aws_security_group":
            yield from _items(after.get("ingress"))
        case "aws_security_group_rule" if after.get("type") == "ingress":
            yield after
        case "aws_vpc_security_group_ingress_rule":
            yield after
        case "azurerm_network_security_rule":
            yield from (r for r in [after] if _inbound(r))
        case "azurerm_network_security_group":
            yield from (r for r in _items(after.get("security_rule")) if _inbound(r))


def _inbound(rule: Json) -> bool:
    direction, access = str(rule.get("direction")), str(rule.get("access"))
    return direction.lower() == "inbound" and access.lower() == "allow"


SOURCES = (
    "cidr_blocks",
    "ipv6_cidr_blocks",
    "cidr_ipv4",
    "cidr_ipv6",
    "source_address_prefix",
    "source_address_prefixes",
)
BLOCKS = ("ingress", "security_rule")
NETWORK_TYPES = {
    "aws_security_group",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "azurerm_network_security_rule",
    "azurerm_network_security_group",
}


def _late(value: Any) -> bool:
    """True if any part of this value is decided during apply."""
    if isinstance(value, dict):
        return any(map(_late, value.values()))
    return any(map(_late, value)) if isinstance(value, list) else value is True


def _late_sources(unknown: Any) -> bool:
    """True if any allowed source, at any depth, is decided during apply."""
    if isinstance(unknown, list):
        return any(map(_late_sources, unknown))
    if not isinstance(unknown, dict):
        return False
    return any(
        _late(v) if k in SOURCES else v is True if k in BLOCKS else _late_sources(v)
        for k, v in unknown.items()
    ) or any(_late_sources(unknown[k]) for k in BLOCKS if k in unknown)


def open_to_the_internet(change: PlannedChange, options: Json) -> Iterator[Problem]:
    if change.type not in NETWORK_TYPES or not change.writes:
        return
    if _late_sources(change.after_unknown):
        yield Problem("some allowed sources are only known during apply", certain=False)
    allowed = set(options["public_ports"])
    for rule in _open_rules(change):
        sources = {str(s).lower() for key in SOURCES for s in _items(rule.get(key))}
        if not sources & ANYWHERE:
            continue
        several = _items(rule.get("destination_port_ranges"))
        entries = [{"destination_port_range": p} for p in several] or [rule]
        for ports in map(_ports, entries):
            if ports is None:
                yield Problem("allows every port from the whole internet")
            elif not set(range(ports[0], ports[1] + 1)) <= allowed:
                shown = str(ports[0]) if ports[0] == ports[1] else f"{ports[0]}-{ports[1]}"
                yield Problem(f"allows port {shown} from the whole internet")


# type -> attribute -> (accepted values, what is wrong otherwise)
Settings = dict[str, dict[str, tuple[tuple[Any, ...], str]]]

PRIVATE: Settings = {
    "aws_db_instance": {
        "publicly_accessible": ((False, None), "database has a public address"),
    },
    "aws_rds_cluster_instance": {
        "publicly_accessible": ((False, None), "database has a public address"),
    },
    "aws_s3_bucket_public_access_block": {
        "block_public_acls": ((True,), "public ACLs are allowed"),
        "block_public_policy": ((True,), "public bucket policies are allowed"),
        "ignore_public_acls": ((True,), "existing public ACLs still apply"),
        "restrict_public_buckets": ((True,), "public buckets are not restricted"),
    },
    "azurerm_storage_account": {
        "allow_nested_items_to_be_public": ((False,), "blobs can be made public"),
    },
    "azurerm_mssql_server": {
        "public_network_access_enabled": ((False,), "server accepts public connections"),
    },
    "azurerm_postgresql_flexible_server": {
        "public_network_access_enabled": ((False,), "server accepts public connections"),
    },
    "azurerm_key_vault": {
        "public_network_access_enabled": ((False,), "vault accepts public connections"),
    },
}

ENCRYPTED: Settings = {
    "aws_db_instance": {"storage_encrypted": ((True,), "storage is not encrypted")},
    "aws_rds_cluster": {"storage_encrypted": ((True,), "storage is not encrypted")},
    "aws_ebs_volume": {"encrypted": ((True,), "volume is not encrypted")},
    "aws_efs_file_system": {"encrypted": ((True,), "file system is not encrypted")},
    "azurerm_storage_account": {
        "https_traffic_only_enabled": ((True,), "plain HTTP is allowed"),
        "min_tls_version": (("TLS1_2", "TLS1_3"), "old TLS versions are allowed"),
    },
}


def _settings(change: PlannedChange, table: Settings) -> Iterator[Problem]:
    if not change.writes:
        return
    for key, (accepted, wrong) in table.get(change.type, {}).items():
        value = change.get(key)
        if value is UNKNOWN:
            yield Problem(f"{key} is only known during apply", certain=False)
        elif value not in accepted:
            yield Problem(wrong)


def public_data(change: PlannedChange, options: Json) -> Iterator[Problem]:
    yield from _settings(change, PRIVATE)


def encryption(change: PlannedChange, options: Json) -> Iterator[Problem]:
    yield from _settings(change, ENCRYPTED)


AWS_POLICIES = {
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
}


def broad_access(change: PlannedChange, options: Json) -> Iterator[Problem]:
    if not change.writes:
        return
    if change.type in AWS_POLICIES:
        policy = change.get("policy")
        if policy is UNKNOWN:
            yield Problem("policy is only known during apply", certain=False)
            return
        for statement in _items(json.loads(policy or "{}").get("Statement")):
            everything = "*" in _items(statement.get("Action"))
            if statement.get("Effect") == "Allow" and (everything or "NotAction" in statement):
                yield Problem("policy allows every action, or every action except a few")
    elif change.type == "azurerm_role_definition":
        for permission in _items(change.after.get("permissions")):
            if "*" in _items(permission.get("actions")):
                yield Problem("role allows every action")
    elif change.type == "azurerm_role_assignment":
        role = str(change.after.get("role_definition_name") or "")
        if role in options["forbidden_azure_roles"]:
            yield Problem(f"assigns the {role} role")


RULES = (
    Rule(
        id="TF001",
        title="Do not destroy data by accident",
        why="Some edits, such as renaming a database, make Terraform delete it and create an "
        "empty one. In a long plan that is easy to miss.",
        fix="Add a moved block or change the edit. If the loss is intended, confirm that a backup "
        "restores, then add a waiver.",
        scope="terraform",
        check=destroys_data,
        options={
            "types": [
                "aws_db_instance",
                "aws_rds_cluster",
                "aws_dynamodb_table",
                "aws_s3_bucket",
                "aws_ebs_volume",
                "aws_efs_file_system",
                "azurerm_storage_account",
                "azurerm_mssql_database",
                "azurerm_postgresql_flexible_server*",
                "azurerm_cosmosdb_account",
                "azurerm_managed_disk",
                "azurerm_key_vault",
            ]
        },
    ),
    Rule(
        id="TF002",
        title="Tag every resource",
        why="Without tags, nobody can tell who owns a resource or which budget pays for it.",
        fix="Set default_tags on the AWS provider, or pass a common tags map to Azure resources.",
        scope="terraform",
        check=required_tags,
        level=Level.WARN,
        options={"tags": ["owner", "environment", "cost-centre"]},
    ),
    Rule(
        id="TF003",
        title="Do not open ports to the internet",
        why="Open management and database ports are found and attacked within minutes.",
        fix="Allow only known address ranges, or reach the service through a load balancer or VPN.",
        scope="terraform",
        check=open_to_the_internet,
        options={"public_ports": [80, 443]},
    ),
    Rule(
        id="TF004",
        title="Keep data stores private",
        why="A public endpoint leaves one leaked password between the internet and the data.",
        fix="Turn public access off and connect through private networking.",
        scope="terraform",
        check=public_data,
    ),
    Rule(
        id="TF005",
        title="Encrypt data at rest and in transit",
        why="It limits the damage from a leaked disk or snapshot. Some stores cannot be encrypted "
        "later without being rebuilt.",
        fix="Set the attribute named in the finding when you create the resource.",
        scope="terraform",
        check=encryption,
    ),
    Rule(
        id="TF006",
        title="Grant only the access that is needed",
        why="With full access, one compromised workload becomes a compromised account.",
        fix="List the actions the workload uses.",
        scope="terraform",
        check=broad_access,
        options={"forbidden_azure_roles": ["Owner", "User Access Administrator"]},
    ),
)
