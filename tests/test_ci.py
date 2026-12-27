"""CI selection must fail closed; publication must use the checked commit."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ci_driver", ROOT / "scripts/ci.py")
assert SPEC is not None and SPEC.loader is not None
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)


@pytest.fixture
def repository(tmp_path):
    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
            cwd=tmp_path, text=True,
        ).strip()

    git("init", "-q")
    git("config", "user.name", "Wei Zhou")
    git("config", "user.email", "zhouwei008@gmail.com")
    (tmp_path / "README.md").write_text("Initial\n")
    git("add", ".")
    git("commit", "-qm", "Initial")
    return tmp_path, git, git("rev-parse", "HEAD")


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_docs_only_uses_core(repository, event):
    root, git, base = repository
    (root / "docs").mkdir()
    (root / "docs/VERIFICATION.md").write_text("Scoped evidence\n")
    git("add", ".")
    git("commit", "-qm", "Docs")
    payload = {"before": base} if event == "push" else {"pull_request": {"base": {"sha": base}}}
    assert ci.plan(root, event, payload)["suite"] == "core"


@pytest.mark.parametrize("path", [
    "pkg/governance/outcome.py", "tests/test_regression.py", "pyproject.toml", "uv.lock",
    ".github/workflows/ci.yml", "scripts/ci.py", ".mcp.json", "package.json", "unknown.txt",
    "skills/tool/SKILL.md", "docs/generated.py",
])
def test_non_display_changes_require_full(repository, path):
    root, git, base = repository
    target = root / path
    target.parent.mkdir(exist_ok=True, parents=True)
    target.write_text("changed\n")
    git("add", ".")
    git("commit", "-qm", "Change")
    assert ci.plan(root, "push", {"before": base})["suite"] == "full"


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch", "release", "merge_group"])
def test_non_diff_events_always_run_full(repository, event):
    root, _, base = repository
    assert ci.plan(root, event, {"before": base})["suite"] == "full"


@pytest.mark.parametrize("base", ["", "0" * 40, "f" * 40, "--help", "x\nsuite=core"])
def test_missing_invalid_or_unavailable_base_requires_full(repository, base):
    root, _, _ = repository
    assert ci.plan(root, "push", {"before": base})["suite"] == "full"


def test_rename_from_runtime_to_markdown_stays_full(repository):
    root, git, _ = repository
    (root / "runtime.py").write_text("pass\n")
    git("add", ".")
    git("commit", "-qm", "Runtime")
    base = git("rev-parse", "HEAD")
    git("mv", "runtime.py", "runtime.md")
    git("commit", "-qm", "Rename")
    assert ci.plan(root, "push", {"before": base})["suite"] == "full"


def test_symlink_named_markdown_requires_full(repository):
    root, git, base = repository
    (root / "README.md").unlink()
    (root / "README.md").symlink_to("elsewhere")
    git("add", ".")
    git("commit", "-qm", "Symlink")
    assert ci.plan(root, "push", {"before": base})["suite"] == "full"


def test_large_diff_does_not_drop_runtime_path_after_300_docs(repository):
    root, git, base = repository
    (root / "docs").mkdir()
    for index in range(305):
        (root / f"docs/{index}.md").write_text("docs\n")
    (root / "runtime.py").write_text("pass\n")
    git("add", ".")
    git("commit", "-qm", "Large diff")
    result = ci.plan(root, "push", {"before": base})
    assert result["suite"] == "full" and result["changed"] == 306


def test_malformed_event_outputs_full_without_interpreting_values(tmp_path):
    event = tmp_path / "event.json"
    event.write_text('{"pull_request": null}')
    output = tmp_path / "output"
    subprocess.run(["python3", str(ROOT / "scripts/ci.py"), "plan", "--event-name",
                    "pull_request", "--event-path", str(event), "--output", str(output)],
                   check=True, cwd=ROOT)
    assert output.read_text() == "suite=full\n"


def run_record(sha, *, number=1, conclusion="success", status="completed", event="release"):
    return {"id": number, "head_sha": sha, "path": ".github/workflows/publish.yml",
            "status": status, "conclusion": conclusion, "event": event}


def test_only_exact_commit_validated_publication_unlocks_registry():
    sha = "a" * 40
    assert not ci.publication_succeeded({"workflow_runs": [run_record("b" * 40)]}, sha)
    assert not ci.publication_succeeded(
        {"workflow_runs": [run_record(sha, event="pull_request")]}, sha,
    )
    assert ci.publication_succeeded({"workflow_runs": [run_record(sha)]}, sha)


def test_newer_failure_cannot_be_hidden_by_older_success():
    sha = "a" * 40
    with pytest.raises(ValueError, match="blocked"):
        ci.publication_succeeded(
            {"workflow_runs": [run_record(sha), run_record(sha, number=2, conclusion="failure")]},
            sha,
        )


def test_incomplete_and_malformed_publication_evidence_is_not_success():
    sha = "a" * 40
    assert not ci.publication_succeeded(
        {"workflow_runs": [run_record(sha, conclusion=None, status="in_progress")]}, sha,
    )
    with pytest.raises(ValueError):
        ci.publication_succeeded(json.loads('{"message": "unavailable"}'), sha)


def test_required_contracts_exist_in_this_repository():
    ci.validate(ROOT)


def test_removing_a_required_contract_is_a_failure(tmp_path):
    # Validation must fail before any test runner can silently omit the missing file.
    import shutil

    for relative in ["pyproject.toml", "server.json", ".mcp.json", ".claude-plugin/plugin.json"]:
        destination = tmp_path / relative
        destination.parent.mkdir(exist_ok=True, parents=True)
        shutil.copy2(ROOT / relative, destination)
    with pytest.raises(ValueError, match="Required contract test missing"):
        ci.validate(tmp_path)
