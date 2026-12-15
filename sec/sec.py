#!/usr/bin/env python3
"""sec: smart contract security tools for any Foundry project, behind one command.

    sec versions                                  versions of every tool in the image
    sec plan    [--profile pr|release]            what each tool would run in this project, and why
    sec run     [--profile pr|release] [--only slither,wake,...]
    sec report  [--report-out file.html]           one self-contained HTML document of every result in .sec/
    sec <tool>  [--profile pr|release]            tool: slither, wake, foundry, echidna, medusa, halmos, certora

Run it from the root of a Foundry project (or pass --project). Without configuration, every tool discovers its work:

    slither   the whole project
    wake      the whole project (wake.toml generated from foundry.toml when missing)
    foundry   fuzz and invariant tests (testFuzz_*, invariant_*)
    echidna   every contract in test/echidna/ (Foundry test mode: setUp() and invariant_* functions)
    medusa    medusa.json at the project root (its own harness: constructor setup, property_* returning bool)
    halmos    every check_* function
    certora   every certora/conf/*.conf

A tool with nothing to run is skipped, not failed. The optional security.toml at the project root overrides any of
it: a table [tool] holds settings for both profiles and [tool.pr] / [tool.release] override them per profile;
`enabled = false` turns a tool off. See README.md of solidity-security-toolbox for every key.

Each tool writes its log (and SARIF, when the tool emits it) to the output folder, adds a section to
$GITHUB_STEP_SUMMARY when it is set, prints GitHub annotations for findings, and exits non-zero when it finds
something or fails. The exit code of `sec run` is the first non-zero exit code.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 outside the image
    import tomli as tomllib

TOOLS = ("slither", "wake", "foundry", "echidna", "medusa", "halmos", "certora")
MEDUSA_HARNESS = (
    "Medusa needs its own harness (setup in the constructor, property_ functions returning bool) and a medusa.json; "
    "Echidna's foundry-mode adapters do not work because Medusa never calls setUp()"
)
HALMOS_ARM64 = (
    "Halmos is not in the linux/arm64 image (its solvers publish no Linux arm64 wheel); "
    "run with --platform linux/amd64 or install Halmos natively"
)
PROFILES = ("pr", "release")
CERTORA = os.environ.get("CERTORA", "/opt/certora")
# Python of the Prover's own virtual environment (its CLI dependencies). Override it for an install outside the image.
CERTORA_PYTHON = os.environ.get("SEC_CERTORA_PYTHON", "/opt/venvs/certora/bin/python")

# Built-in settings, overridden by security.toml. pr: minutes, gates every pull request. release: hours, gates a release.
DEFAULTS: dict[str, dict] = {
    # filter_paths applies only when the project has no slither.config.json (its own filters win).
    "slither": {"fail_on": "medium", "filter_paths": "(^|/)(test|tests|script|lib|node_modules)/", "args": []},
    "wake": {"detectors": ["all"], "args": []},
    "foundry": {
        "match_test": "^(testFuzz|invariant)",
        "args": [],
        "pr": {"fuzz_runs": 1000, "invariant_runs": 256, "invariant_depth": 64},
        "release": {"fuzz_runs": 50000, "invariant_runs": 2000, "invariant_depth": 128},
    },
    "echidna": {
        "dir": "test/echidna",
        "config": "",
        "pr": {"test_limit": 50000},
        "release": {"test_limit": 2000000},
    },
    "medusa": {
        "config": "medusa.json",
        "pr": {"test_limit": 200000, "timeout": 600},
        "release": {"test_limit": 20000000, "timeout": 7200},
    },
    "halmos": {
        "match_test": "^check_",
        "args": [],
        "pr": {"solver_timeout_assertion": 60000},
        "release": {"solver_timeout_assertion": 600000},
    },
    "certora": {"confs": "certora/conf/*.conf", "pr_rules": {}},
}


# ------------------------------------------------------------------------------------------------------------ context


class Context:
    def __init__(self, profile: str, config: dict, out: Path):
        self.profile = profile
        self.config = config
        self.out = out

    def settings(self, tool: str) -> dict:
        """Built-in defaults, then security.toml, each base table first and its profile table on top."""
        merged: dict = {}
        for table in (DEFAULTS.get(tool, {}), self.config.get(tool, {})):
            merged.update({k: v for k, v in table.items() if k not in PROFILES})
            merged.update(table.get(self.profile, {}))
        return merged


class Skip(Exception):
    """The tool has nothing to run in this project."""


# ------------------------------------------------------------------------------------------------------------ helpers


def run(cmd: list[str], log: Path, env: dict | None = None) -> int:
    """Runs a command, streaming its output to the console and to the log. Returns the exit code."""
    print(f"$ {' '.join(cmd)}", flush=True)
    with log.open("a") as f:
        f.write(f"$ {' '.join(cmd)}\n")
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, bufsize=1)
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            f.write(line)
        return proc.wait()


def summary(title: str, ok: bool | None, lines: list[str], note: str = "") -> None:
    """One Markdown section in the GitHub job summary (or on the console outside GitHub). ok=None means skipped."""
    icon = {True: "✅", False: "❌", None: "⏭️"}[ok]
    text = [f"### {icon} {title}", ""]
    if note:
        text += [note, ""]
    if lines:
        text += ["```", *lines, "```", ""]
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a") as f:
            f.write("\n".join(text) + "\n")
    print("\n".join(text), flush=True)


def annotate(message: str, title: str, file: str = "", line: int = 0) -> None:
    if not os.environ.get("GITHUB_ACTIONS"):
        return
    where = f" file={file},line={line}" if file else ""
    print(f"::error{where} title={title}::{message}", flush=True)


def grep(log: Path, pattern: str) -> list[str]:
    if not log.exists():
        return []
    rx = re.compile(pattern)
    return [ln.rstrip() for ln in log.read_text(errors="replace").splitlines() if rx.search(ln)]


def sources(pattern: str, root: str = ".") -> list[Path]:
    """Solidity files of the project matching a regex, outside lib/, out/ and node_modules/."""
    rx = re.compile(pattern, re.M)
    found = []
    for path in Path(root).rglob("*.sol"):
        if any(part in {"lib", "out", "cache", "node_modules", ".git"} for part in path.parts):
            continue
        if rx.search(path.read_text(errors="replace")):
            found.append(path)
    return sorted(found)


def prepare_environment() -> None:
    """Environment every tool shares; a variable the caller already set wins.

    FOUNDRY_DYNAMIC_TEST_LINKING=false: with it on, forge rewrites test files that deploy contracts with `new` and the
    build-info no longer matches the files on disk, so Slither and Echidna map findings to the wrong lines (or abort).
    """
    os.environ.setdefault("FOUNDRY_DYNAMIC_TEST_LINKING", "false")
    prepare_home()


def prepare_home() -> None:
    """Points ~/.svm at the compilers baked into the image (GitHub Actions replaces HOME in container jobs)."""
    svm = os.environ.get("SEC_SVM")
    home_svm = Path.home() / ".svm"
    if svm and Path(svm).is_dir() and not home_svm.exists():
        home_svm.parent.mkdir(parents=True, exist_ok=True)
        home_svm.symlink_to(svm)


def solc_bin_dir() -> str:
    """A folder with solc-<version> for every compiler under ~/.svm (the Prover looks solc up by that name)."""
    folder = Path("/tmp/sec-solc")
    folder.mkdir(exist_ok=True)
    for binary in glob.glob(str(Path.home() / ".svm/*/solc-*")):
        link = folder / Path(binary).name
        if not link.exists():
            link.symlink_to(binary)
    return str(folder)


def rebase_sarif(path: Path) -> None:
    """Makes every file location relative to the repository root, so GitHub anchors findings on the diff.

    Tools write paths relative to the project (or absolute). When the project sits in a subfolder of the repository,
    SEC_SARIF_PREFIX (set by the reusable workflow to its working-directory) is prepended.
    """
    if not path.exists():
        return
    prefix = os.environ.get("SEC_SARIF_PREFIX", "").strip("/")
    project = str(Path.cwd()) + "/"
    data = json.loads(path.read_text())
    for run_ in data.get("runs", []):
        for result in run_.get("results", []):
            for loc in result.get("locations", []):
                artifact = loc.get("physicalLocation", {}).get("artifactLocation", {})
                uri = artifact.get("uri", "")
                if uri.startswith("file://"):
                    uri = uri[len("file://"):]
                if uri.startswith(project):
                    uri = uri[len(project):]
                if uri and not uri.startswith("/") and prefix and prefix != ".":
                    uri = f"{prefix}/{uri}"
                artifact["uri"] = uri
                artifact.pop("uriBaseId", None)
    path.write_text(json.dumps(data))


def sarif_count(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(len(r.get("results", [])) for r in json.loads(path.read_text()).get("runs", []))


# ------------------------------------------------------------------------------------------------------------ tools


def tool_slither(ctx: Context, s: dict) -> int:
    log, sarif, report = ctx.out / "slither.log", ctx.out / "slither.sarif", ctx.out / "slither.json"
    for f in (sarif, report):
        f.unlink(missing_ok=True)
    # Stale build-info (from a deleted or renamed file) breaks crytic-compile: rebuild it from scratch.
    shutil.rmtree("out/build-info", ignore_errors=True)
    if run(["forge", "build", "--build-info", "--force"], log) != 0:
        summary("Slither", False, [], "Compilation failed; see the job log.")
        return 1
    fail = s["fail_on"]
    cmd = ["slither", ".", "--ignore-compile", f"--fail-{fail}", "--sarif", str(sarif), "--json", str(report)]
    if not Path("slither.config.json").exists() and s["filter_paths"]:
        cmd += ["--filter-paths", s["filter_paths"]]
    code = run([*cmd, *s["args"]], log)
    rebase_sarif(sarif)
    counts: dict[str, int] = {}
    if report.exists():
        for d in (json.loads(report.read_text()).get("results") or {}).get("detectors", []):
            counts[d["impact"]] = counts.get(d["impact"], 0) + 1
    found = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "no findings"
    summary("Slither", code == 0, [found], f"Fails on {fail} and above. Findings: Security tab and pull request diff.")
    return code


def tool_wake(ctx: Context, s: dict) -> int:
    log, sarif = ctx.out / "wake.log", ctx.out / "wake.sarif"
    sarif.unlink(missing_ok=True)
    if not Path("wake.toml").exists():
        # Remappings, solc version and EVM version imported from foundry.toml.
        if run(["wake", "init", "config"], log) != 0:
            summary("Wake", False, [], "Could not generate wake.toml from foundry.toml.")
            return 1
    exported = Path("wake-detections.sarif")  # where Wake writes it, at the project root
    exported.unlink(missing_ok=True)
    code = run(["wake", "detect", "--export", "sarif", *s["args"], *s["detectors"]], log)
    if exported.exists():
        shutil.move(exported, sarif)
    elif code == 0:
        # An empty run must still be uploaded, or code scanning keeps showing alerts that were already fixed.
        empty = {"tool": {"driver": {"name": "Wake", "informationUri": "https://getwake.io"}}, "results": []}
        sarif.write_text(json.dumps({"version": "2.1.0", "runs": [empty]}))
    rebase_sarif(sarif)
    lines = grep(log, r"^╭─ \[") or [f"{sarif_count(sarif)} findings"]
    summary("Wake", code == 0, lines, "Detectors: " + " ".join(s["detectors"]))
    return code


def tool_foundry(ctx: Context, s: dict) -> int:
    log = ctx.out / "foundry.log"
    if not sources(r"function\s+(testFuzz|invariant)\w*\s*\("):
        raise Skip("no testFuzz_* or invariant_* functions")
    env = dict(os.environ)
    for key, var in (("fuzz_runs", "FOUNDRY_FUZZ_RUNS"), ("invariant_runs", "FOUNDRY_INVARIANT_RUNS"),
                     ("invariant_depth", "FOUNDRY_INVARIANT_DEPTH")):
        if key in s:
            env[var] = str(s[key])
    if "profile" in s:
        env["FOUNDRY_PROFILE"] = s["profile"]
    code = run(["forge", "test", "--match-test", s["match_test"], *s["args"]], log, env=env)
    lines = grep(log, r"^Ran \d+ test suites|^\[FAIL|^Suite result: FAILED")
    note = f"fuzz runs {s.get('fuzz_runs')}, invariant runs {s.get('invariant_runs')} x depth {s.get('invariant_depth')}"
    summary("Foundry fuzz and invariants", code == 0, lines[-20:], note)
    if code != 0:
        annotate("A fuzz or invariant test failed; the counterexample is in the job log.", "Foundry")
    return code


def echidna_contracts(folder: str) -> list[tuple[str, str]]:
    """(file, contract) for every non-abstract contract declared in the Echidna folder."""
    found = []
    for path in sorted(Path(folder).rglob("*.sol")) if Path(folder).is_dir() else []:
        for name in re.findall(r"^\s*contract\s+(\w+)", path.read_text(errors="replace"), re.M):
            found.append((str(path), name))
    return found


def tool_echidna(ctx: Context, s: dict) -> int:
    log = ctx.out / "echidna.log"
    campaigns = [(c.get("file", "."), c["contract"]) for c in s["campaigns"]] if "campaigns" in s else \
        echidna_contracts(s["dir"])
    if not campaigns:
        raise Skip(f"no contract in {s['dir']}/ and no [echidna] campaigns")
    config = s["config"] or next((p for p in (f"{s['dir']}/echidna.yaml", "echidna.yaml") if Path(p).exists()), "")
    worst, lines = 0, []
    for _, name in campaigns:
        corpus = ctx.out / "echidna-corpus" / name
        cmd = ["echidna", ".", "--contract", name, "--format", "text", "--corpus-dir", str(corpus)]
        if config:
            cmd += ["--config", config]
        else:
            cmd += ["--test-mode", "foundry", "--crytic-args", "--foundry-compile-all"]
        for key, flag in (("test_limit", "--test-limit"), ("seq_len", "--seq-len"), ("workers", "--workers")):
            if key in s:
                cmd += [flag, str(s[key])]
        started = time.monotonic()
        code = run(cmd, log)
        lines.append(f"{name}: {'passed' if code == 0 else 'FAILED'} in {time.monotonic() - started:.0f} s")
        if code != 0:
            annotate(f"Echidna broke a property of {name}; the shrunk call sequence is in the job log.", "Echidna")
        worst = worst or code
    lines += sorted(set(grep(log, r"^\S.*\): (passing|failed)")))
    summary("Echidna", worst == 0, lines, f"{s.get('test_limit')} calls per campaign; config: {config or 'built-in'}")
    return worst


def tool_medusa(ctx: Context, s: dict) -> int:
    log = ctx.out / "medusa.log"
    config = s["config"]
    if not Path(config).exists():
        raise Skip(f"no {config}. {MEDUSA_HARNESS}")
    cmd = ["medusa", "fuzz", "--config", config, "--no-color", "--corpus-dir", str(ctx.out / "medusa-corpus")]
    for key, flag in (("test_limit", "--test-limit"), ("timeout", "--timeout"), ("workers", "--workers")):
        if key in s:
            cmd += [flag, str(s[key])]
    code = run([*cmd, *s.get("args", [])], log)
    lines = grep(log, r"\[(PASSED|FAILED)\]|Test summary")
    note = f"limit: {s.get('test_limit')} calls or {s.get('timeout')} s, whichever comes first; config: {config}"
    summary("Medusa", code == 0, [ln.lstrip("⇾ ") for ln in lines], note)
    for line in lines:
        if "[FAILED]" in line:
            annotate(line.lstrip("⇾ ") + " (shrunk call sequence in the job log)", "Medusa")
    return code


def tool_halmos(ctx: Context, s: dict) -> int:
    log = ctx.out / "halmos.log"
    if not sources(r"function\s+check_\w*\s*\("):
        raise Skip("no check_* functions")
    if shutil.which("halmos") is None and platform.machine() in ("aarch64", "arm64"):
        raise Skip(HALMOS_ARM64)
    cmd = ["halmos", "--match-test", s["match_test"]]
    if "match_contract" in s:
        cmd += ["--match-contract", s["match_contract"]]
    if "solver_timeout_assertion" in s:
        cmd += ["--solver-timeout-assertion", str(s["solver_timeout_assertion"])]
    code = run([*cmd, *s["args"]], log)
    lines = grep(log, r"^\[(PASS|FAIL|TIMEOUT|ERROR)\]|Symbolic test result")
    summary("Halmos (symbolic execution)", code == 0, lines)
    for line in lines:
        if line.startswith("[") and not line.startswith("[PASS]"):
            annotate(line, "Halmos")
    return code


def certora_verdicts(run_dir: Path) -> list[str]:
    """Verdict of every rule, from the tree view the local Prover writes under emv-*/Reports."""
    status = glob.glob(str(run_dir / "Reports/treeView/treeViewStatus_*.json"))
    if not status:
        return []
    latest = max(status, key=lambda p: int(p.rsplit("_", 1)[1].split(".")[0]))
    lines = []
    for rule in json.loads(Path(latest).read_text()).get("rules", []):
        bad = [c["name"] for c in rule.get("children", []) if c.get("status") != "VERIFIED"]
        lines.append(f"{rule['name']}: {rule['status']}" + (f" (not verified: {', '.join(bad)})" if bad else ""))
    return lines


def tool_certora(ctx: Context, s: dict) -> int:
    log = ctx.out / "certora.log"
    confs = s["confs"] if isinstance(s["confs"], list) else sorted(glob.glob(s["confs"]))
    if not confs:
        raise Skip("no Certora configuration (certora/conf/*.conf)")
    # The Prover runs locally (open source, no key): it needs solc-<version> on PATH, so compile first.
    if run(["forge", "build"], log) != 0:
        summary("Certora Prover", False, [], "Compilation failed; see the job log.")
        return 1
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join([CERTORA, str(Path(CERTORA_PYTHON).parent), solc_bin_dir(), env.get("PATH", "")])
    reports = ctx.out / "certora"
    reports.mkdir(exist_ok=True)
    worst, lines = 0, []
    for conf in confs:
        stem = Path(conf).stem
        rules = s["pr_rules"].get(stem, []) if ctx.profile == "pr" else []
        cmd = [CERTORA_PYTHON, f"{CERTORA}/certoraRun.py", conf]
        for rule in rules:
            cmd += ["--rule", rule]
        before = set(glob.glob("emv-*"))
        code = run(cmd, log, env=env)
        new = sorted(set(glob.glob("emv-*")) - before, key=os.path.getmtime)
        verdicts: list[str] = []
        if new:
            target = reports / stem
            shutil.rmtree(target, ignore_errors=True)
            shutil.move(new[-1], target)
            verdicts = certora_verdicts(target)
        scope = f"{len(rules)} selected rules" if rules else "every rule"
        lines += [f"{stem} ({scope}): {'verified' if code == 0 else 'FAILED'}", *("  " + v for v in verdicts)]
        for v in verdicts:
            if not v.endswith(": VERIFIED"):
                annotate(f"{stem}: {v}", "Certora")
        worst = worst or code
    shutil.rmtree(".certora_internal", ignore_errors=True)
    summary("Certora Prover (local, open source)", worst == 0, lines, "Full HTML reports: job artifact, certora/.")
    return worst


RUNNERS = {
    "slither": tool_slither,
    "wake": tool_wake,
    "foundry": tool_foundry,
    "echidna": tool_echidna,
    "medusa": tool_medusa,
    "halmos": tool_halmos,
    "certora": tool_certora,
}

# ------------------------------------------------------------------------------------------------------------ commands


def collect_versions() -> list[tuple[str, str, bool]]:
    """(tool, first line of its version output, ok) for every tool of the image."""
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join([CERTORA, str(Path(CERTORA_PYTHON).parent), env["PATH"]])
    checks = [
        ("forge", ["forge", "--version"]),
        ("slither", ["slither", "--version"]),
        ("wake", ["wake", "--version"]),
        ("echidna", ["echidna", "--version"]),
        ("medusa", ["medusa", "--version"]),
        ("halmos", ["halmos", "--version"]),
        ("certora", [CERTORA_PYTHON, f"{CERTORA}/certoraRun.py", "--version"]),
        ("z3", ["z3", "--version"]),
        ("cvc5", ["cvc5", "--version"]),
        ("java", ["java", "-version"]),
        ("rust", ["rustc", "--version"]),
        ("python", ["python3", "--version"]),
    ]
    found = []
    for name, cmd in checks:
        if name == "halmos" and shutil.which("halmos") is None and platform.machine() in ("aarch64", "arm64"):
            found.append((name, "not available on linux/arm64 (see sec halmos)", True))
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
            out = (res.stdout + res.stderr).strip().splitlines()
            ok = res.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            out, ok = [str(exc)], False
        first = next((ln for ln in out if ln.strip()), "")
        found.append((name, first.strip() if ok else "ERROR: " + " | ".join(out[-3:]), ok))
    certora_ref = Path(CERTORA, "VERSION")
    if certora_ref.exists():
        found.append(("certora-src", f"Certora Prover source: {certora_ref.read_text().strip()}", True))
    return found


def versions() -> int:
    found = collect_versions()
    for name, text, _ in found:
        print(f"{'' if name == 'certora-src' else name:10} {text}")
    return 0 if all(ok for _, _, ok in found) else 1


def plan(ctx: Context) -> int:
    for tool in TOOLS:
        s = ctx.settings(tool)
        if s.get("enabled", True) is False:
            print(f"{tool:8} off (security.toml)")
            continue
        if tool == "foundry":
            files = sources(r"function\s+(testFuzz|invariant)\w*\s*\(")
            what = f"{len(files)} files with fuzz or invariant tests"
        elif tool == "echidna":
            what = ", ".join(n for _, n in echidna_contracts(s["dir"])) or f"nothing in {s['dir']}/"
        elif tool == "medusa":
            what = s["config"] if Path(s["config"]).exists() else f"no {s['config']}"
        elif tool == "halmos":
            files = sources(r"function\s+check_\w*\s*\(")
            what = f"{len(files)} files with check_ functions"
        elif tool == "certora":
            confs = s["confs"] if isinstance(s["confs"], list) else sorted(glob.glob(s["confs"]))
            what = ", ".join(confs) or "no certora/conf/*.conf"
        else:
            what = "whole project"
        print(f"{tool:8} {what}")
        print(f"{'':8} {json.dumps(s, sort_keys=True)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="sec", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", choices=["versions", "plan", "run", "report", *TOOLS])
    parser.add_argument("--profile", choices=PROFILES, default="pr")
    parser.add_argument("--only", help="comma-separated tools for `run`")
    parser.add_argument("--project", default=".", help="root of the Foundry project")
    parser.add_argument("--config", default="security.toml", help="relative to the project root; optional")
    parser.add_argument("--out", default=".sec", help="logs, SARIF and reports, relative to the project root")
    parser.add_argument("--report-out", help="`report`: HTML file to write (default <out>/report.html)")
    args = parser.parse_args()

    if args.command == "versions":
        return versions()

    os.chdir(args.project)
    if not Path("foundry.toml").exists():
        print(f"sec: no foundry.toml in {Path.cwd()}", file=sys.stderr)
        return 2
    config = tomllib.loads(Path(args.config).read_text()) if Path(args.config).exists() else {}
    unknown = set(config) - set(TOOLS) - {"report"}
    if unknown:
        print(f"sec: unknown tables in {args.config}: {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    prepare_environment()
    ctx = Context(args.profile, config, out)
    if args.command == "plan":
        return plan(ctx)

    if args.command == "report":
        # report.py sits next to this file; `sec` is usually a symlink to it.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from report import build_report  # noqa: PLC0415  (only `sec report` needs it)

        target = Path(args.report_out) if args.report_out else out / "report.html"
        return build_report(ctx, config, args.config, target, collect_versions)

    tools = [args.command] if args.command in TOOLS else (args.only.split(",") if args.only else list(TOOLS))
    worst = 0
    for tool in tools:
        if tool not in RUNNERS:
            print(f"sec: unknown tool {tool}", file=sys.stderr)
            return 2
        settings = ctx.settings(tool)
        print(f"\n=== {tool} (profile {args.profile})", flush=True)
        started = time.time()
        reason = ""
        if settings.get("enabled", True) is False:
            summary(tool.capitalize(), None, [], f"Turned off in {args.config}.")
            record_run(out, tool, args.profile, "skipped", 0, started, f"turned off in {args.config}", settings)
            continue
        try:
            code = RUNNERS[tool](ctx, settings)
            status = "passed" if code == 0 else "failed"
        except Skip as skipped:
            summary(tool.capitalize(), None, [], f"Skipped: {skipped}.")
            code, status, reason = 0, "skipped", str(skipped)
        except FileNotFoundError as missing:
            summary(tool.capitalize(), False, [], f"Tool not installed: {missing.filename}.")
            code, status, reason = 127, "error", f"tool not installed: {missing.filename}"
        record_run(out, tool, args.profile, status, code, started, reason, settings)
        print(f"=== {tool}: exit {code}", flush=True)
        worst = worst or code
    return worst


def record_run(out: Path, tool: str, profile: str, status: str, code: int, started: float, reason: str,
               settings: dict) -> None:
    """Structured record of one tool run (.sec/runs/<tool>.json), read by `sec report`."""
    runs = out / "runs"
    runs.mkdir(exist_ok=True)
    record = {
        "tool": tool,
        "profile": profile,
        "status": status,
        "exit_code": code,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "duration_s": round(time.time() - started, 1),
        "reason": reason,
        "settings": settings,
    }
    (runs / f"{tool}.json").write_text(json.dumps(record, indent=2, default=str))


if __name__ == "__main__":
    sys.exit(main())
