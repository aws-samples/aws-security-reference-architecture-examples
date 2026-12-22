"""Regression test for the lint configuration (#388).

Lints tests/lint/negative_control.py with ruff, flake8 and complexipy, using the
repository's own configuration, and checks that every expected rule code is
still reported. Also checks that every rule family selected in the
configuration has a control, so a newly selected family can't go untested.

The control file only sees settings that apply to it, so settings scoped to
other paths (excludes, per-file ignores) and the complexipy table are pinned:
changing them fails test_path_scoped_lint_settings_are_pinned until PINNED_* is
updated, so the change is reviewed rather than silent.
"""

import configparser
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CONTROL = Path(__file__).with_name("negative_control.py").relative_to(REPO)

# One code per selected ruff entry (pyproject.toml [tool.ruff.lint] select).
EXPECTED_RUFF = {
    "A001",
    "ARG001",
    "B006",
    "C401",
    "C901",
    "COM818",
    "D103",
    "D417",
    "ERA001",
    "EXE003",
    "F841",
    "FIX002",
    "ISC001",
    "ISC002",
    "N802",
    "PT015",
    "RET504",
    "RSE102",
    "S108",
    "SIM102",
    "T100",
    "T201",
    "TD002",
    "UP031",
    "UP032",
    "YTT101",
    *(f"PTH{n}" for n in range(100, 125)),
}
# One code per selected flake8 family (.flake8 select).
EXPECTED_FLAKE8 = {"CFQ002", "DUO138", "E225", "E501", "ECE001", "TAE002", "W504"}
# complexipy must fail this function at the configured max-complexity-allowed.
COMPLEXIPY_FUNCTION = "deep_nesting"

# Settings that can disable rules for aws_sra_examples/ without affecting the
# control file. Absent keys are pinned as None. Update these only after checking
# that the change doesn't silence a rule family for the solutions code.
RUFF_PATH_SCOPED_KEYS = ("exclude", "extend-exclude", "per-file-ignores", "extend-per-file-ignores", "extend-select", "extend-ignore")
PINNED_RUFF = {
    "tool.ruff": dict.fromkeys(RUFF_PATH_SCOPED_KEYS),
    "tool.ruff.lint": {
        **dict.fromkeys(RUFF_PATH_SCOPED_KEYS),
        "per-file-ignores": {"**/inline_lambda.py": ["D100", "D103"]},
    },
}
FLAKE8_PATH_SCOPED_KEYS = ("exclude", "extend-exclude", "per-file-ignores", "extend-select", "extend-ignore")
PINNED_FLAKE8 = {**dict.fromkeys(FLAKE8_PATH_SCOPED_KEYS), "exclude": [".git", "__pycache__", ".vscode"]}
PINNED_COMPLEXIPY = {"max-complexity-allowed": 15}


def _tool(name: str) -> str:
    """Return the path of a lint tool installed next to the running interpreter."""
    candidate = Path(sys.executable).parent / name
    found = str(candidate) if candidate.exists() else shutil.which(name)
    assert found, f"{name} is not installed in this environment"
    return found


def _run(name: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([_tool(name), *args], cwd=REPO, capture_output=True, text=True, check=False)


def _covers(selector: str, codes: set[str]) -> bool:
    """Return True if a code belongs to the selector: the exact code, or the prefix followed by a digit."""
    return any(code == selector or re.fullmatch(rf"{re.escape(selector)}\d+", code) for code in codes)


def test_ruff_reports_every_expected_code() -> None:
    result = _run("ruff", "check", "--no-cache", "--output-format", "json", "--exit-zero", str(CONTROL))
    assert result.returncode == 0, result.stderr
    reported = {item["code"] for item in json.loads(result.stdout)}
    missing = sorted(EXPECTED_RUFF - reported)
    assert not missing, f"ruff no longer reports: {missing}"


def _pyproject() -> dict:
    return tomllib.loads((REPO / "pyproject.toml").read_text())


def _flake8_config() -> configparser.SectionProxy:
    config = configparser.ConfigParser()
    config.read(REPO / ".flake8")
    return config["flake8"]


def _flake8_list(value: str | None) -> list[str] | None:
    return None if value is None else [item.strip() for item in value.replace("\n", ",").split(",") if item.strip()]


def test_every_selected_ruff_family_has_a_control() -> None:
    lint = _pyproject()["tool"]["ruff"]["lint"]
    select = [*lint["select"], *lint.get("extend-select", [])]
    uncovered = [selector for selector in select if not _covers(selector, EXPECTED_RUFF)]
    assert not uncovered, f"selected in pyproject.toml but no control in {CONTROL}: {uncovered}"


def test_flake8_reports_every_expected_code() -> None:
    result = _run("flake8", "--format=%(code)s", "--exit-zero", str(CONTROL))
    assert result.returncode == 0, result.stderr
    reported = set(result.stdout.split())
    missing = sorted(EXPECTED_FLAKE8 - reported)
    assert not missing, f"flake8 no longer reports: {missing}"


def test_every_selected_flake8_family_has_a_control() -> None:
    flake8 = _flake8_config()
    select = [*(_flake8_list(flake8.get("select")) or []), *(_flake8_list(flake8.get("extend-select")) or [])]
    uncovered = [selector for selector in select if not _covers(selector, EXPECTED_FLAKE8)]
    assert not uncovered, f"selected in .flake8 but no control in {CONTROL}: {uncovered}"


def test_complexipy_fails_the_complex_function() -> None:
    result = _run("complexipy", str(CONTROL), "--failed")
    assert result.returncode != 0, f"complexipy passed {CONTROL}:\n{result.stdout}"
    assert COMPLEXIPY_FUNCTION in result.stdout, result.stdout


def test_path_scoped_lint_settings_are_pinned() -> None:
    pyproject = _pyproject()
    ruff = {
        "tool.ruff": {key: pyproject["tool"]["ruff"].get(key) for key in RUFF_PATH_SCOPED_KEYS},
        "tool.ruff.lint": {key: pyproject["tool"]["ruff"]["lint"].get(key) for key in RUFF_PATH_SCOPED_KEYS},
    }
    flake8 = {key: _flake8_list(_flake8_config().get(key)) for key in FLAKE8_PATH_SCOPED_KEYS}
    complexipy = pyproject["tool"].get("complexipy")
    changed = {
        name: {"pinned": pinned, "actual": actual}
        for name, pinned, actual in (("ruff", PINNED_RUFF, ruff), ("flake8", PINNED_FLAKE8, flake8), ("complexipy", PINNED_COMPLEXIPY, complexipy))
        if pinned != actual
    }
    assert not changed, f"path-scoped lint settings changed; review them, then update PINNED_* in {Path(__file__).name}: {changed}"


# Every other key that can change what gets linted (ruff include/extend-include/force-exclude, flake8 filename,
# underscore spellings such as per_file_ignores) must be reviewed before it lands, so the config may hold only these keys.
ALLOWED_RUFF_KEYS = {"line-length", "target-version", "lint"}
ALLOWED_RUFF_LINT_KEYS = {"select", "ignore", "mccabe", "per-file-ignores", "pydocstyle"}
ALLOWED_FLAKE8_KEYS = {"exclude", "ignore", "max-line-length", "max-parameters-amount", "select"}
# CI lints this tree (.github/workflows/static-checking.yml: `ruff check aws_sra_examples`, `flake8 aws_sra_examples`).
LINTED_TREE = "aws_sra_examples"


def test_lint_config_holds_only_reviewed_keys() -> None:
    """pyproject [tool.ruff] and .flake8 hold only reviewed keys."""
    ruff = _pyproject()["tool"]["ruff"]
    flake8 = {key.replace("_", "-") for key in _flake8_config()}
    unexpected = {
        "tool.ruff": sorted(set(ruff) - ALLOWED_RUFF_KEYS),
        "tool.ruff.lint": sorted(set(ruff["lint"]) - ALLOWED_RUFF_LINT_KEYS),
        "flake8": sorted(flake8 - ALLOWED_FLAKE8_KEYS),
    }
    assert not any(unexpected.values()), f"unreviewed lint settings (they can disable linting of {LINTED_TREE}/): {unexpected}"


def _tracked_python_files() -> set[str]:
    """Tracked plus untracked-but-not-ignored files, which is what the linters see on disk (identical in CI's clean checkout)."""
    command = ["git", "ls-files", "--cached", "--others", "--exclude-standard", f"{LINTED_TREE}/*.py"]
    result = subprocess.run(command, cwd=REPO, capture_output=True, text=True, check=True)
    files = set(result.stdout.split())
    assert len(files) > 50, "positive control: git ls-files found too few Python files"
    return files


def test_ruff_lints_every_tracked_python_file() -> None:
    """The CI ruff command reaches every tracked file, whatever config file (ruff.toml, nested configs) is in play."""
    result = _run("ruff", "check", "--no-cache", "--show-files", LINTED_TREE)
    assert result.returncode == 0, result.stderr
    linted = {str(Path(line.strip()).resolve().relative_to(REPO)) for line in result.stdout.splitlines() if line.strip().endswith(".py")}
    skipped = sorted(_tracked_python_files() - linted)
    assert not skipped, f"ruff check {LINTED_TREE} no longer lints: {skipped}"


def test_flake8_lints_every_tracked_python_file() -> None:
    """The CI flake8 command reaches every tracked file, whatever config file (setup.cfg, tox.ini) is in play."""
    result = _run("flake8", "--benchmark", "--exit-zero", "--select=E999", LINTED_TREE)
    processed = re.search(r"^(\d+)\s+total files processed", result.stdout, re.MULTILINE)
    assert processed, result.stdout + result.stderr
    assert int(processed.group(1)) == len(_tracked_python_files()), f"flake8 {LINTED_TREE} processed {processed.group(1)} files"


def test_no_file_level_lint_suppression() -> None:
    """A file-level `# ruff: noqa` or `# flake8: noqa` silences every rule for that file."""
    pattern = re.compile(r"^\s*#\s*(ruff|flake8)\s*:\s*noqa\b", re.IGNORECASE | re.MULTILINE)
    suppressed = sorted(path for path in _tracked_python_files() if pattern.search((REPO / path).read_text()))
    assert not suppressed, f"file-level lint suppression in: {suppressed}"


def test_no_nested_ruff_config() -> None:
    """No ruff config below the root: ruff applies the closest ruff.toml, .ruff.toml or [tool.ruff] to each
    file, so a nested one can swap the rule set for its subtree without hiding a single file."""
    listed = subprocess.run(["git", "ls-files", "*ruff.toml", "*pyproject.toml"], cwd=REPO, capture_output=True, text=True, check=True)

    def is_ruff_config(path: str) -> bool:
        return path.endswith("ruff.toml") or "[tool.ruff" in (REPO / path).read_text()

    nested = sorted(path for path in listed.stdout.split() if path != "pyproject.toml" and is_ruff_config(path))
    assert not nested, f"nested ruff config applies its own rules below its folder: {nested}"
