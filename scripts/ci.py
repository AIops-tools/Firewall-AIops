"""Shared CI driver; runtime authorization and governance are outside this module."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE_TESTS = (
    "tests/test_smoke.py",
    "tests/test_cli_audited.py",
    "tests/test_cli_governed_exit.py",
    "tests/test_tool_annotations.py",
    "tests/test_package_layout.py",
    "tests/test_audit_guardrails.py",
    "tests/test_mcp_execution_outcomes.py",
    "tests/test_ci.py",
)
DOC_FILES = {"README.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md"}


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=root, text=True, stderr=subprocess.PIPE)


def documentation(path: str) -> bool:
    parts = Path(path).parts
    return path in DOC_FILES or (
        len(parts) > 1 and parts[0] == "docs" and path.endswith(".md")
        and ".." not in parts and not any(part.startswith(".") for part in parts)
    )


def plan(root: Path, event_name: str, event: dict) -> dict:
    """Only a complete, regular-file, documentation-only diff can use core tests."""
    result = {"suite": "full", "reason": "event-requires-full", "changed": None}
    if event_name not in {"pull_request", "push"}:
        return result
    if event_name == "pull_request":
        base = event.get("pull_request", {}).get("base", {}).get("sha", "")
    else:
        base = event.get("before", "")
    if not isinstance(base, str) or not re.fullmatch(r"[0-9a-f]{40}", base) or set(base) == {"0"}:
        return {**result, "reason": "missing-base"}
    try:
        paths = git(root, "diff", "--name-only", "--no-renames", "-z", base, "HEAD").split("\0")
        paths = [path for path in paths if path]
        result["changed"] = len(paths)
        if not paths or not all(documentation(path) for path in paths):
            return {**result, "reason": "runtime-config-or-unclassified"}
        for revision in (base, "HEAD"):
            for path in paths:
                entry = git(root, "ls-tree", "-z", revision, "--", path)
                if entry and entry.split(" ", 1)[0] != "100644":
                    return {**result, "reason": "non-regular-documentation"}
        # Do not turn whitespace failures into a fast green check.
        subprocess.run(["git", "diff", "--check", base, "HEAD"], cwd=root, check=True)
    except (subprocess.CalledProcessError, OSError, UnicodeError):
        return {**result, "reason": "diff-unavailable-or-invalid"}
    return {"suite": "core", "reason": "documentation-only", "changed": len(paths)}


def project(root: Path) -> tuple[dict, str]:
    data = tomllib.loads((root / "pyproject.toml").read_text())
    packages = data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
    if len(packages) != 1 or not re.fullmatch(r"[a-z][a-z0-9_]*", packages[0]):
        raise ValueError("CI requires exactly one named Python package")
    return data["project"], packages[0]


def validate(root: Path) -> None:
    meta, _ = project(root)
    for relative in CORE_TESTS:
        if not (root / relative).is_file():
            raise ValueError(f"Required contract test missing: {relative}")
    server = json.loads((root / "server.json").read_text())
    plugin = json.loads((root / ".claude-plugin/plugin.json").read_text())
    versions = [meta["version"], server["version"], plugin["version"]]
    versions.extend(package["version"] for package in server["packages"])
    if len(set(versions)) != 1:
        raise ValueError("Package/server/plugin versions disagree")
    first_line = (root / "README.md").read_text().splitlines()[0]
    if first_line != f"<!-- mcp-name: {server['name']} -->":
        raise ValueError("README ownership marker disagrees with server.json")
    if len(server["description"]) > 100:
        raise ValueError("MCP Registry description exceeds 100 characters")
    mcp = json.loads((root / ".mcp.json").read_text())["mcpServers"]
    expected = f"{meta['name']}=={meta['version']}"
    if not any(expected in entry.get("args", []) for entry in mcp.values()):
        raise ValueError("MCP installer does not pin the project version")


def run_suite(root: Path, suite: str, fresh_wheel: bool = False) -> int:
    validate(root)
    _, package = project(root)
    output = root / "ci-results"
    output.mkdir(exist_ok=True)
    report = {
        "commit": git(root, "rev-parse", "HEAD").strip(), "suite": suite,
        "python": sys.version, "mcp": importlib.metadata.version("mcp"),
        "lock_sha256": hashlib.sha256((root / "uv.lock").read_bytes()).hexdigest(),
        "stages": [],
    }

    def stage(name: str, command: list[str]) -> int:
        started = time.monotonic()
        with (output / f"{name}.log").open("w") as log:
            process = subprocess.Popen(
                command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            assert process.stdout is not None
            for line in process.stdout:
                print(line, end="", flush=True)
                log.write(line)
            code = process.wait()
        report["stages"].append(
            {"name": name, "exit": code, "seconds": round(time.monotonic() - started, 2)}
        )
        return code

    try:
        tests = list(CORE_TESTS) if suite == "core" else []
        stage("pytest", [sys.executable, "-m", "pytest", "-q", *tests,
                         "--junitxml=ci-results/pytest.xml"])
        stage("ruff", [sys.executable, "-m", "ruff", "check", "."])
        stage("bandit", [sys.executable, "-m", "bandit", "-r", package, "-ll", "-q"])
        if stage("build", ["uv", "build", "--out-dir", "ci-results/dist"]) == 0:
            command = [sys.executable, "scripts/verify_ci_wheel.py"]
            if fresh_wheel:
                command.append("--fresh-dependencies")
            stage("wheel", command)
    finally:
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with Path(summary).open("a") as stream:
                stream.write(f"\nSuite: **{suite}**; Python {sys.version.split()[0]}; "
                             f"MCP {report['mcp']}.\n\n")
                for row in report["stages"]:
                    stream.write(f"- {row['name']}: exit {row['exit']} ({row['seconds']} s)\n")
                stream.write("\nScheduled failure owner: @zw008. Triage before the next release; "
                             "a scheduled run never replaces release validation.\n")
    return int(any(row["exit"] for row in report["stages"]))


def publication_succeeded(payload: dict, sha: str) -> bool:
    runs = payload.get("workflow_runs")
    if not isinstance(runs, list):
        raise ValueError("GitHub workflow response has no workflow_runs list")
    matching = [run for run in runs if run.get("head_sha") == sha
                and run.get("path") == ".github/workflows/publish.yml"
                and run.get("event") in {"release", "workflow_dispatch"}]
    if not matching:
        return False
    latest = max(matching, key=lambda run: run["id"])
    if latest.get("status") != "completed":
        return False
    if latest.get("conclusion") != "success":
        raise ValueError("Validated PyPI publication failed; registry publication is blocked")
    return True


def wait_publish(root: Path) -> None:
    meta, _ = project(root)
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ["GH_TOKEN"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid repository identifier")
    sha = git(root, "rev-parse", "HEAD").strip()
    url = f"https://api.github.com/repos/{repo}/actions/workflows/publish.yml/runs"
    deadline = time.monotonic() + 1800
    while time.monotonic() < deadline:
        request = urllib.request.Request(
            f"{url}?head_sha={sha}&per_page=100",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            ready = publication_succeeded(json.load(response), sha)
        if ready:
            try:
                pypi = f"https://pypi.org/pypi/{meta['name']}/{meta['version']}/json"
                with urllib.request.urlopen(pypi, timeout=20) as response:
                    data = json.load(response)
                if data["info"]["version"] == meta["version"] and any(
                    file["packagetype"] == "bdist_wheel" for file in data["urls"]
                ):
                    print("Exact-commit full checks and PyPI wheel are confirmed.")
                    return
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
        print("Waiting for this commit's validated PyPI publication...", flush=True)
        time.sleep(15)
    raise TimeoutError("Validated PyPI publication was not ready within 30 minutes")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    selection = sub.add_parser("plan")
    selection.add_argument("--event-name", default=os.environ.get("GITHUB_EVENT_NAME", "manual"))
    selection.add_argument("--event-path", type=Path, default=os.environ.get("GITHUB_EVENT_PATH"))
    selection.add_argument("--output", type=Path, default=os.environ.get("GITHUB_OUTPUT"))
    run = sub.add_parser("run")
    run.add_argument("--suite", choices=["core", "full"], default="full")
    run.add_argument("--fresh-wheel", action="store_true")
    sub.add_parser("wait-publish")
    args = parser.parse_args()
    if args.command == "plan":
        try:
            event = json.loads(args.event_path.read_text()) if args.event_path else {}
            result = plan(ROOT, args.event_name, event)
        except (OSError, ValueError, AttributeError, TypeError):
            result = {"suite": "full", "reason": "unreadable-event", "changed": None}
        print(json.dumps(result))
        if args.output:
            with args.output.open("a") as stream:
                stream.write(f"suite={result['suite']}\n")
        return 0
    if args.command == "wait-publish":
        wait_publish(ROOT)
        return 0
    return run_suite(ROOT, args.suite, args.fresh_wheel)


if __name__ == "__main__":
    raise SystemExit(main())
