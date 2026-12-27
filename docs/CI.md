# CI and release validation

Every PR and push to `main`/`bootstrap` runs CI. A complete Git diff selects the
suite; there are no workflow-level path filters. Only ordinary Markdown changes
to top-level contributor documentation or `docs/` can select `core`. Core still
runs the fixed smoke, audit, CLI outcome, annotations, package-layout, MCP outcome
and CI-policy regressions, Ruff, Bandit (zero Medium+), builds distributions and
tests an installed wheel outside the checkout.

Source, tests, skills, manifests, configuration, dependencies, workflows,
unknown paths, missing history and file-mode changes use the full repository
suite. Renames include both sides. More than 300 changed paths do not truncate
selection. Manual runs, merge queues and scheduled runs always use full tests.
Only superseded PR runs are cancelled; release jobs have no such cancellation.

The regular lane restores the Git-tracked `uv.lock` with `uv sync --locked --dev` using Python
3.11. Weekly full runs are staggered across the product line. A separate weekly
dependency-compatibility workflow resolves allowed upgrades in its disposable
runner, uses Python 3.13, runs full checks and retains the resolved lock. It never
updates the checked-in lock. Dependency upgrades should arrive as separate,
reviewed changes; maintainers compare compatibility evidence before updating it.

The maintainer `@zw008` owns scheduled failures: inspect the failed stage and
retained evidence, triage before the next release, and rerun the corrected
commit. A scheduled result never substitutes for release checks. No issue or
external message is automatically posted by these workflows. CI status checks
are provided; repository branch-protection settings are not changed here.

PyPI publication depends on full locked and latest-allowed-dependency suites
and fresh-dependency wheel validation,
and uploads the same distributions produced by the checked job. MCP Registry
publication waits for successful PyPI publication from the exact checked-out
commit, then confirms the version has a wheel. A failed or cancelled latest
publication run blocks Registry publication. Manual Registry repairs must use
the original validated release ref, rather than unrelated newer `main` commits.

The handbook's five root gates, full-line release validation, PyPI fresh-install
verification and tag/release → PyPI → main → other-channel order remain required.
This CI change does not alter runtime authorization, audit, budgets or undo.
Passing local/CI tests does not establish new live-platform verification.

Artifacts retain the selected suite, environment/lock identity, per-stage times,
test results, distributions and installed-wheel source correspondence for 14
days. Compare job creation/start times with execution times before attributing
delays to the tests. Runtime credentials and live targets are not needed.

Local equivalents after `uv sync --locked --dev`:

```bash
uv run --frozen --no-sync python scripts/ci.py run --suite core
uv run --frozen --no-sync python scripts/ci.py run --suite full
uv run --frozen --no-sync python scripts/ci.py run --suite full --fresh-wheel
```

The common CI files are maintained in the private handbook's `templates/ci/`.
Its `scripts/sync_ci.py --check` and standards gate detect drift; tools remain
independently buildable and do not fetch the private handbook in their runners.

Implementation references: [GitHub reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows),
[workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax),
and [uv locking/syncing](https://docs.astral.sh/uv/concepts/projects/sync/).
