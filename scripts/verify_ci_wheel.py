"""Install the built wheel outside the checkout and verify its protocol contract."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ci import ROOT, project


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fresh-dependencies", action="store_true")
    args = parser.parse_args()
    meta, package = project(ROOT)
    wheels = list((ROOT / "ci-results/dist").glob("*.whl"))
    if len(wheels) != 1:
        raise ValueError("Expected exactly one newly built wheel")
    with tempfile.TemporaryDirectory(prefix="aiops-ci-wheel-") as folder:
        work = Path(folder)
        python = work / "venv/bin/python"
        subprocess.run(["uv", "venv", "--python", sys.executable, str(work / "venv")],
                       check=True, cwd=work)
        if args.fresh_dependencies:
            pytest_version = importlib.metadata.version("pytest")
            install = [str(wheels[0]), f"pytest=={pytest_version}"]
            subprocess.run(["uv", "pip", "install", "--python", str(python), *install],
                           cwd=work, check=True)
        else:
            requirements = work / "requirements.txt"
            subprocess.run(["uv", "export", "--locked", "--dev", "--no-emit-project",
                            "--output-file", str(requirements)], cwd=ROOT, check=True,
                           stdout=subprocess.DEVNULL)
            subprocess.run(["uv", "pip", "sync", "--python", str(python), str(requirements)],
                           cwd=work, check=True)
            subprocess.run(["uv", "pip", "install", "--python", str(python), "--no-deps",
                            str(wheels[0])], cwd=work, check=True)
        script = """
import hashlib, importlib, importlib.metadata, json, pathlib, sys
name, package, version, checkout = sys.argv[1:]
module = importlib.import_module(package)
installed = pathlib.Path(module.__file__).resolve().parent
source = pathlib.Path(checkout) / package
assert not installed.is_relative_to(pathlib.Path(checkout).resolve()), installed
assert importlib.metadata.version(name) == version
def hashes(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*.py') if '__pycache__' not in p.parts}
expected, actual = hashes(source), hashes(installed)
assert expected and expected == actual, 'Installed Python sources differ from checkout'
print(json.dumps({'distribution': name, 'version': version, 'installed': str(installed),
                  'source_files_verified': len(expected),
                  'mcp': importlib.metadata.version('mcp')}))
"""
        result = subprocess.check_output(
            [str(python), "-c", script, meta["name"], package, meta["version"], str(ROOT)],
            cwd=work, text=True,
        )
        proof = json.loads(result)
        proof["wheel_sha256"] = hashlib.sha256(wheels[0].read_bytes()).hexdigest()
        proof["fresh_dependencies"] = args.fresh_dependencies
        (ROOT / "ci-results/wheel.json").write_text(json.dumps(proof, indent=2) + "\n")
        print(result, flush=True)
        test = "test_mcp_execution_outcomes.py"
        shutil.copy2(ROOT / "tests" / test, work / test)
        environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
        environment["AIOPS_TEST_PACKAGE"] = package
        subprocess.run([str(python), "-m", "pytest", "-q", test], cwd=work,
                       env=environment, check=True)


if __name__ == "__main__":
    main()
