import json

import pytest

from standards_gate import config, load
from standards_gate.model import InputError, Level
from tests.build import TODAY, change, run

WAIVER = """
waivers:
  - rule: TF001
    target: aws_db_instance.x
    reason: Moved to Aurora, restore tested
    owner: jane
    expires: 2026-06-30
"""


def standards(tmp_path, text):
    path = tmp_path / "standards.yaml"
    path.write_text(text)
    return config.load(path, TODAY)


def test_levels_and_options_can_change(tmp_path):
    loaded = standards(tmp_path, "rules:\n  K8S005: off\n  TF002: {level: block, tags: [team]}")
    assert loaded.rules["K8S005"].level is Level.OFF
    (finding,) = run(change("aws_vpc", tags={}), standards=loaded).findings
    assert finding.message == "missing tags: team"
    assert finding.blocks


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("rules: {TF01: off}", "unknown rule TF01"),
        ("rules: {TF002: {tag: [a]}}", "unknown key tag"),
        ("rules: {TF002: loud}", "level must be"),
        ("rules: {TF002: {tags: owner}}", "tags must be a list"),
        ("rule: {}", "unknown key rule"),
        ("[]\n- a", "standards.yaml"),
        (WAIVER.replace("    owner: jane\n", ""), "every waiver needs"),
        (WAIVER.replace("2026-06-30", "2027-06-30"), "more than 180 days"),
        (WAIVER.replace("2026-06-30", "soon"), "must be a date"),
        (WAIVER.replace("TF001", "TF999"), "unknown rule TF999"),
    ],
)
def test_mistakes_in_the_standards_file_are_errors(tmp_path, text, message):
    with pytest.raises(InputError, match=message):
        standards(tmp_path, text)


def test_a_waiver_unblocks_one_resource_and_is_still_shown(tmp_path):
    result = run(change("aws_db_instance", ("delete",)), standards=standards(tmp_path, WAIVER))
    assert not result.blocked
    assert result.findings[0].waived_by == "jane"
    assert result.stale == ()


def test_an_expired_waiver_blocks_again_and_is_reported(tmp_path):
    loaded = standards(tmp_path, WAIVER)
    late = loaded.waivers[0].expires.replace(month=7, day=1)
    result = run(change("aws_db_instance", ("delete",)), standards=loaded, today=late)
    assert result.blocked
    assert result.stale == loaded.waivers


def write_plan(tmp_path, **extra):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps({"planned_values": {}, "resource_changes": []} | extra))
    return path


def test_data_sources_are_not_changes(tmp_path):
    entry = {"address": "data.a.b", "type": "a", "mode": "data", "change": {"actions": ["read"]}}
    assert load.plan(write_plan(tmp_path, resource_changes=[entry])) == []


def test_a_partial_plan_is_refused(tmp_path):
    with pytest.raises(InputError, match="incomplete"):
        load.plan(write_plan(tmp_path, errored=True))


def test_a_state_file_is_not_a_plan(tmp_path):
    path = tmp_path / "state.json"
    path.write_text('{"values": {}}')
    with pytest.raises(InputError, match="not a plan"):
        load.plan(path)


def test_lists_are_expanded(tmp_path):
    path = tmp_path / "all.yaml"
    path.write_text(
        "apiVersion: v1\nkind: List\nitems:\n"
        "- {apiVersion: v1, kind: Pod, metadata: {name: a}}\n"
        "- {apiVersion: v1, kind: Pod, metadata: {name: b}}\n---\n"
    )
    assert [m.name for m in load.manifests([path])] == ["a", "b"]


@pytest.mark.parametrize("text", ["a: [", "just text", "name: values-file"])
def test_files_that_are_not_manifests_are_refused(tmp_path, text):
    path = tmp_path / "bad.yaml"
    path.write_text(text)
    with pytest.raises(InputError):
        load.manifests([path])


def test_an_empty_or_missing_folder_is_refused(tmp_path):
    for path in (tmp_path, tmp_path / "nope"):
        with pytest.raises(InputError):
            load.manifests([path])
