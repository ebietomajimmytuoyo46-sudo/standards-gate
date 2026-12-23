import json
from pathlib import Path

import pytest

from standards_gate import cli

ROOT = Path(__file__).parent.parent
PLAN = str(ROOT / "examples/terraform/plan.json")
GOOD = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: ok}\n"


def test_a_real_plan(capsys):
    assert cli.main(["check", "--plan", PLAN, "--format", "json"]) == cli.BLOCKED
    found = json.loads(capsys.readouterr().out)["findings"]
    blocking = {(f["rule"], f["target"]) for f in found if f["blocks"]}
    assert blocking == {
        ("TF003", "aws_security_group.bastion"),
        ("TF004", "aws_db_instance.orders"),
        ("TF005", "aws_db_instance.orders"),
        ("TF006", "aws_iam_policy.deploy"),
    }
    assert [f["target"] for f in found if not f["certain"]] == [
        "aws_vpc_security_group_ingress_rule.office"
    ]


def test_clean_input_passes(tmp_path, capsys):
    path = tmp_path / "ok.yaml"
    path.write_text(GOOD)
    assert cli.main(["check", "--manifests", str(path)]) == cli.PASSED
    assert capsys.readouterr().out.startswith("PASSED")


def test_checking_nothing_is_a_usage_error():
    with pytest.raises(SystemExit) as stopped:
        cli.main(["check"])
    assert stopped.value.code == 2


def test_unreadable_input_has_its_own_exit_code(tmp_path, capsys):
    assert cli.main(["check", "--plan", str(tmp_path / "nope.json")]) == cli.UNREADABLE
    assert "nope.json" in capsys.readouterr().err


def test_markdown_cells_cannot_break_the_table(tmp_path, capsys):
    path = tmp_path / "x.yaml"
    path.write_text('apiVersion: v1\nkind: Secret\nmetadata: {name: "a|b"}\ndata: {k: dg==}\n')
    cli.main(["check", "--manifests", str(path), "--format", "markdown"])
    assert r"Secret/a\|b" in capsys.readouterr().out


def test_the_handbook_matches_the_rules(capsys):
    cli.main(["handbook"])
    written = (ROOT / "docs/standards.md").read_text(encoding="utf-8")
    assert capsys.readouterr().out == written


def test_the_readme_example_is_real_output(capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    cli.main(["check", "--manifests", "examples/kubernetes"])
    assert capsys.readouterr().out.strip() in (ROOT / "README.md").read_text(encoding="utf-8")


def test_the_example_standards_file_loads():
    assert cli.main(["check", "--plan", PLAN, "--standards", str(ROOT / "examples/standards.yaml")])
