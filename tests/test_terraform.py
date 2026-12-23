import json

import pytest

from tests.build import change, hits


@pytest.mark.parametrize(
    ("actions", "word"),
    [
        (("delete",), "destroyed"),
        (("delete", "create"), "replaced"),
        (("create", "delete"), "replaced"),
    ],
)
def test_losing_a_database_is_blocked(actions, word):
    (finding,) = hits(change("aws_db_instance", actions), rule="TF001")
    assert word in finding.message
    assert finding.blocks


@pytest.mark.parametrize("actions", [("update",), ("create",), ("no-op",), ("forget",)])
def test_other_changes_to_a_database_keep_its_data(actions):
    assert not hits(change("aws_db_instance", actions), rule="TF001")


def test_replacing_a_server_is_normal():
    assert not hits(change("aws_instance", ("delete", "create")), rule="TF001")


def test_provider_default_tags_count():
    tags = {"owner": "a", "environment": "dev", "cost-centre": "1"}
    assert not hits(change("aws_vpc", tags=None, tags_all=tags), rule="TF002")


def test_empty_tags_are_missing_but_late_ones_are_not():
    c = change(
        "azurerm_resource_group", tags={"owner": ""}, unknown={"tags": {"environment": True}}
    )
    (finding,) = hits(c, rule="TF002")
    assert finding.message == "missing tags: owner, cost-centre"


def test_resources_that_cannot_be_tagged_are_skipped():
    assert not hits(change("aws_route", route_table_id="r"), rule="TF002")


def ingress(low, high, protocol="tcp", **sources):
    return {"from_port": low, "to_port": high, "protocol": protocol, **sources}


WORLD = {"cidr_blocks": ["0.0.0.0/0"]}


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (ingress(22, 22, **WORLD), "port 22 "),
        (ingress(0, 65535, **WORLD), "port 0-65535"),
        (ingress(0, 0, "-1", **WORLD), "every port"),
        (ingress(443, 444, **WORLD), "port 443-444"),
        (ingress(22, 22, ipv6_cidr_blocks=["::/0"]), "port 22 "),
    ],
)
def test_ports_open_to_the_internet(entry, message):
    (finding,) = hits(change("aws_security_group", ingress=[entry]), rule="TF003")
    assert message in finding.message


@pytest.mark.parametrize(
    "entry", [ingress(443, 443, **WORLD), ingress(22, 22, cidr_blocks=["10.0.0.0/8"])]
)
def test_acceptable_ingress(entry):
    assert not hits(change("aws_security_group", ingress=[entry]), rule="TF003")


def azure(**settings):
    rule = {"direction": "Inbound", "access": "Allow", "source_address_prefix": "*"}
    return change("azurerm_network_security_rule", **rule | settings)


@pytest.mark.parametrize(
    ("rule", "count"),
    [
        (azure(destination_port_range="3389"), 1),
        (azure(destination_port_range="*"), 1),
        (azure(destination_port_ranges=["22", "443", "5432"]), 2),
        (azure(destination_port_range="22", source_address_prefix="Internet"), 1),
        (azure(destination_port_range="443"), 0),
        (azure(destination_port_range="22", access="Deny"), 0),
        (azure(destination_port_range="22", direction="Outbound"), 0),
    ],
)
def test_azure_security_rules(rule, count):
    assert len(hits(rule, rule="TF003")) == count


def test_an_unknown_source_is_never_a_silent_pass():
    late = {"ingress": [{"cidr_blocks": [True]}]}
    c = change("aws_security_group", ingress=[ingress(22, 22, cidr_blocks=[None])], unknown=late)
    (finding,) = hits(c, rule="TF003")
    assert not finding.certain
    assert not finding.blocks


def test_a_known_problem_is_still_reported_next_to_an_unknown_one():
    entries = [ingress(22, 22, **WORLD), ingress(8443, 8443, cidr_blocks=[None])]
    c = change(
        "aws_security_group", ingress=entries, unknown={"ingress": [{}, {"cidr_blocks": [True]}]}
    )
    assert {f.certain for f in hits(c, rule="TF003")} == {True, False}


def test_public_and_unencrypted_database():
    c = change("aws_db_instance", publicly_accessible=True, storage_encrypted=False)
    assert len(hits(c, rule="TF004")) == 1
    assert len(hits(c, rule="TF005")) == 1


def test_unset_encryption_is_not_encryption():
    assert hits(change("aws_ebs_volume", encrypted=None), rule="TF005")


def test_encryption_decided_during_apply_needs_a_person():
    (finding,) = hits(change("aws_rds_cluster", unknown={"storage_encrypted": True}), rule="TF005")
    assert not finding.certain


def test_destroying_a_public_database_does_not_complain_that_it_was_public():
    assert not hits(change("aws_db_instance", ("delete",)), rule="TF005")


@pytest.mark.parametrize(
    ("statement", "bad"),
    [
        ({"Effect": "Allow", "Action": "*"}, True),
        ({"Effect": "Allow", "Action": ["s3:GetObject", "*"]}, True),
        ({"Effect": "Allow", "NotAction": "iam:*"}, True),
        ({"Effect": "Deny", "Action": "*"}, False),
        ({"Effect": "Allow", "Action": "s3:*"}, False),
    ],
)
def test_iam_policies(statement, bad):
    policy = json.dumps({"Statement": statement})
    assert bool(hits(change("aws_iam_policy", policy=policy), rule="TF006")) is bad


def test_azure_owner_role():
    assert hits(change("azurerm_role_assignment", role_definition_name="Owner"), rule="TF006")
    assert not hits(change("azurerm_role_assignment", role_definition_name="Reader"), rule="TF006")
