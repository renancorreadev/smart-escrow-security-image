"""`sec report`: one self-contained HTML document with every result `sec` left in the output folder.

The collectors below turn each tool's raw output into plain data:

    runs/<tool>.json     status, duration, profile and skip reason of each run (written by `sec`)
    slither.json         static analysis findings
    wake.sarif           detector findings
    foundry.log          fuzz and invariant tests
    echidna.log          property campaigns
    medusa.log           property campaigns
    halmos.log           symbolic proofs
    certora/<conf>/      the local Prover's reports: verdict, duration and counterexample of every rule

Certora is translated, not copied: each rule gets its `///` comment from the spec as a plain-language description,
its verdict in words, and, when it fails, the counterexample reduced to the rule's own calls, the state they wrote and
the assertion that broke. The spec header and the methods block become the assumptions and limits of the proof.

The page is the template next to this file with the data embedded as JSON; the project's theme (colors, fonts and
logo, from [report] in security.toml) is inlined, fonts and images as data URIs, so the file needs no network.
"""

from __future__ import annotations

import base64
import datetime as dt
import glob
import json
import mimetypes
import os
import re
import subprocess
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 outside the image
    import tomli as tomllib

HERE = Path(__file__).resolve().parent
TOOL_NAMES = {
    "slither": "Slither",
    "wake": "Wake",
    "foundry": "Foundry",
    "echidna": "Echidna",
    "medusa": "Medusa",
    "halmos": "Halmos",
    "certora": "Certora Prover",
}

# Neutral defaults; a project overrides any of them with its own theme file ([report] theme in security.toml).
DEFAULT_THEME = {
    "name": "default",
    "colors": {
        "brand": "#1f3a5f",
        "brand_strong": "#13263f",
        "on_brand": "#ffffff",
        "accent": "#2f6db3",
        "ink": "#1d1d1b",
        "muted": "#5f6368",
        "surface": "#ffffff",
        "surface_alt": "#f4f5f7",
        "line": "#dcdfe4",
        "dark_surface": "#151515",
        "dark_surface_alt": "#202020",
        "dark_ink": "#ececea",
        "dark_muted": "#a9acb1",
        "dark_line": "#33363b",
        "dark_brand": "#8fb4e3",
    },
    "fonts": {"heading": "", "body": "", "mono": "", "files": {}},
    "logo": "",
    "logo_alt": "",
}


# ------------------------------------------------------------------------------------------------------------ helpers


def read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def snippet(file: str, start: int, end: int, context: int = 2, prefix: str = "") -> dict | None:
    """Source lines around a finding, with line numbers. Paths may carry the repository prefix of the SARIF."""
    candidates = [file]
    if prefix and file.startswith(prefix.rstrip("/") + "/"):
        candidates.append(file[len(prefix.rstrip("/")) + 1:])
    for candidate in candidates:
        lines = read_text(Path(candidate)).splitlines()
        if lines and start:
            first = max(1, start - context)
            last = min(len(lines), (end or start) + context)
            return {
                "file": candidate,
                "first": first,
                "highlight": [start, end or start],
                "lines": lines[first - 1:last],
            }
    return None


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def data_uri(path: Path) -> str:
    mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    if path.suffix == ".woff2":
        mime = "font/woff2"
    elif path.suffix == ".woff":
        mime = "font/woff"
    elif path.suffix == ".svg":
        mime = "image/svg+xml"
    return f"data:{mime};base64,{base64.b64encode(path.read_bytes()).decode()}"


# ------------------------------------------------------------------------------------------------------------ runs


def collect_runs(out: Path) -> dict:
    runs = {}
    for path in sorted(out.glob("runs/*.json")):
        record = read_json(path)
        if record:
            runs[record["tool"]] = record
    return runs


# ------------------------------------------------------------------------------------------------------------ static


SEVERITY_ORDER = ["high", "medium", "low", "informational", "optimization"]


def collect_slither(out: Path, prefix: str) -> list[dict]:
    report = read_json(out / "slither.json") or {}
    findings = []
    for d in (report.get("results") or {}).get("detectors", []):
        element = next((e for e in d.get("elements", []) if e.get("source_mapping", {}).get("lines")), None)
        mapping = (element or {}).get("source_mapping", {})
        lines = mapping.get("lines") or []
        file = mapping.get("filename_relative", "")
        findings.append({
            "tool": "slither",
            "rule": d.get("check", ""),
            "severity": (d.get("impact") or "").lower(),
            "confidence": (d.get("confidence") or "").lower(),
            "message": (d.get("description") or "").strip(),
            "file": file,
            "line": lines[0] if lines else 0,
            "snippet": snippet(file, lines[0], lines[-1], prefix=prefix) if lines else None,
            "help": f"https://github.com/crytic/slither/wiki/Detector-Documentation#{d.get('check', '')}",
        })
    return findings


def collect_wake(out: Path, prefix: str) -> list[dict]:
    sarif = read_json(out / "wake.sarif") or {}
    findings = []
    level_to_severity = {"error": "high", "warning": "medium", "note": "low", "none": "informational"}
    for run in sarif.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            location = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            file = location.get("artifactLocation", {}).get("uri", "")
            region = location.get("region", {})
            start, end = region.get("startLine", 0), region.get("endLine", 0)
            rule = rules.get(result.get("ruleId"), {})
            findings.append({
                "tool": "wake",
                "rule": result.get("ruleId", ""),
                "severity": level_to_severity.get(result.get("level", "warning"), "medium"),
                "confidence": "",
                "message": (result.get("message", {}).get("text") or rule.get("shortDescription", {}).get("text", "")),
                "file": file,
                "line": start,
                "snippet": snippet(file, start, end, prefix=prefix) if start else None,
                "help": rule.get("helpUri", ""),
            })
    return findings


# ------------------------------------------------------------------------------------------------------------ dynamic


FOUNDRY_TEST = re.compile(r"(\w+)\(([^()]*)\)\s*\(([^()]*)\)\s*$")


def collect_foundry(out: Path) -> dict:
    """Tests of the fuzz/invariant run. A failing invariant spans several lines: `[FAIL: reason]`, the shrunk call
    sequence, then the test name; a failing fuzz test carries reason and name on one line (the reason may contain
    brackets, e.g. args=[1])."""
    log = re.sub(r"\x1b\[[0-9;]*m", "", read_text(out / "foundry.log"))
    tests: dict[tuple[str, str], dict] = {}
    suite = ""
    pending = None  # failure waiting for its test name
    for raw in log.splitlines():
        line = raw.strip()
        if line.startswith("Failing tests:"):
            break  # forge repeats every failure in a final summary
        m = re.match(r"Ran \d+ tests? for (\S+)", line)
        if m:
            suite = m.group(1)
            continue
        if line.startswith("[PASS]") or line.startswith("[FAIL"):
            passed = line.startswith("[PASS]")
            name_match = FOUNDRY_TEST.search(line)
            head = (line[:name_match.start()] if name_match else line).strip()
            if head.endswith("]"):
                head = head[:-1]  # the bracket closing [FAIL ...], not one inside the reason
            reason = "" if passed else re.sub(r"^\[FAIL:?\s*", "", head).strip()
            entry = {"suite": suite, "status": "passed" if passed else "failed", "reason": reason, "sequence": []}
            if name_match:
                entry.update(name=name_match.group(1), stats=name_match.group(3))
                # A fuzz failure ends with "; counterexample: calldata=0x... args=[...]": keep the reason, show the call.
                if "; counterexample:" in reason:
                    entry["reason"], cex = reason.split("; counterexample:", 1)
                    args = re.search(r"args=\[(.*)\]\s*$", cex)
                    if args:
                        entry["sequence"] = [f"{entry['name']}({args.group(1)})"]
                tests[(suite, entry["name"])] = entry
            else:
                pending = entry
            continue
        if pending is not None:
            call = re.search(r"calldata=(\w+\([^)]*\))\s+args=(\[.*\])", line)
            if call and len(pending["sequence"]) < 8:
                pending["sequence"].append(f"{call.group(1).split('(')[0]}{call.group(2).replace('[', '(', 1)[:-1]})")
                continue
            name_match = FOUNDRY_TEST.match(line)
            if name_match:
                pending.update(name=name_match.group(1), stats=name_match.group(3))
                tests[(suite, pending["name"])] = pending
                pending = None
    result = []
    for entry in tests.values():
        entry["kind"] = "invariant" if entry["name"].startswith("invariant") else "fuzz"
        result.append(entry)
    return {"tests": result}


def collect_echidna(out: Path) -> dict:
    log = read_text(out / "echidna.log")
    campaigns = []
    current = None
    for line in log.splitlines():
        if line.startswith("$ echidna"):
            m = re.search(r"--contract (\S+)", line)
            current = {"contract": m.group(1) if m else "?", "properties": {}, "calls": "", "coverage": ""}
            campaigns.append(current)
            continue
        if current is None:
            continue
        m = re.match(r"^(\w+)\(([^)]*)\):\s+(passing|failed!?|FAILED)", line.strip())
        if m:
            name = m.group(1)
            passed = m.group(3) == "passing"
            kind = "invariant" if name.startswith("invariant") else "action"
            # The last verdict wins: Echidna prints the table during and after the campaign.
            current["properties"][name] = {"name": name, "kind": kind, "status": "passed" if passed else "failed"}
        m = re.match(r"Total calls:\s*(\d+)", line.strip())
        if m:
            current["calls"] = m.group(1)
        m = re.match(r"Unique instructions:\s*(\d+)", line.strip())
        if m:
            current["coverage"] = m.group(1)
    for c in campaigns:
        c["properties"] = list(c["properties"].values())
        c["status"] = "failed" if any(p["status"] == "failed" for p in c["properties"]) else "passed"
    return {"campaigns": campaigns}


def collect_medusa(out: Path) -> dict:
    log = read_text(out / "medusa.log")
    tests = {}
    for line in log.splitlines():
        m = re.search(r"\[(PASSED|FAILED)\]\s+(Property|Assertion) Test:\s+(\S+)", line)
        if m:
            tests[m.group(3)] = {
                "name": m.group(3),
                "kind": m.group(2).lower(),
                "status": "passed" if m.group(1) == "PASSED" else "failed",
            }
    return {"tests": list(tests.values())}


def collect_halmos(out: Path) -> dict:
    log = re.sub(r"\x1b\[[0-9;]*m", "", read_text(out / "halmos.log"))
    props = []
    for line in log.splitlines():
        m = re.match(r"\[(PASS|FAIL|TIMEOUT|ERROR)\]\s+(\w+)\(([^)]*)\)\s*(\(.*\))?", line.strip())
        if m:
            status = {"PASS": "passed", "FAIL": "failed", "TIMEOUT": "inconclusive", "ERROR": "error"}[m.group(1)]
            props.append({"name": m.group(2), "status": status, "stats": (m.group(4) or "").strip("() ")})
    return {"properties": props}


# ------------------------------------------------------------------------------------------------------------ certora

CERTORA_STATUS = {
    "VERIFIED": "passed",
    "VIOLATED": "failed",
    "SANITY_FAILED": "sanity",
    "TIMEOUT": "inconclusive",
    "UNKNOWN": "inconclusive",
    "ERROR": "error",
    "SKIPPED": "skipped",
}
TRACE_SKIP = {"Global State", "Setup", "rule parameters setup", "Return", "Evaluate branch condition"}
# Environment fields the rule does not use, the raw calldata of parametric rules and the method descriptor.
NOISY_VARIABLES = re.compile(r"^(e\.(block\.|tx\.|msg\.value$)|args(\.length)?$|f\.)")
VALUE_ARROW = re.compile(r"\s*↪\s*'?([^']*)'?\s*$")


def split_value(text: str) -> tuple[str, str]:
    """`expr ↪ 'value'` (Certora's notation) -> (expr, value)."""
    m = VALUE_ARROW.search(text)
    return (text[:m.start()].strip(), m.group(1)) if m else (text.strip(), "")


def readable(text: str) -> str:
    """`expr ↪ 'value'` -> `expr = value`, the way a reader writes it."""
    expr, value = split_value(text)
    return f"{expr} = {value}" if value != "" else expr


def fill_message(message: dict | None) -> str:
    if not message:
        return ""
    text, args = message.get("text", ""), message.get("arguments", [])

    def sub(match):
        i = int(match.group(1))
        return str(args[i].get("value")) if i < len(args) else match.group(0)

    return re.sub(r"\{(\d+)\}", sub, text)


def counterexample(output: Path, contracts: set[str]) -> dict | None:
    """The rule's own steps (assumptions, calls with their arguments and the state each call wrote), the assertion
    that broke with both sides evaluated, and the inputs the Prover chose."""
    data = read_json(output)
    if not data or not data.get("callTrace"):
        return None
    steps = []
    failed = None
    for node in data["callTrace"].get("childrenList", []):
        label = fill_message(node.get("message"))
        if label in TRACE_SKIP or not label:
            continue
        children = node.get("childrenList", [])
        if label.startswith("assert"):
            evaluated = None
            for child in children:
                text = fill_message(child.get("message"))
                if text.endswith("'false'"):
                    operands = []
                    for grand in child.get("childrenList", [])[:4]:
                        expr, value = split_value(fill_message(grand.get("message")))
                        operands.append({"expr": expr, "value": value})
                    evaluated = {"expression": split_value(text)[0], "operands": operands}
            entry = {"kind": "assert", "label": label[len("assert"):].strip(), "evaluated": evaluated}
            steps.append(entry)
            if evaluated:
                failed = entry
            continue
        if label.startswith("require"):
            steps.append({"kind": "assume", "label": label[len("require"):].strip(), "detail": "", "writes": []})
            continue
        # The first child of a call is the same call with its argument values filled in.
        detail = next((readable(fill_message(c.get("message"))) for c in children
                       if "(" in fill_message(c.get("message"))), "")
        writes = []
        for child in children:
            for grand in child.get("childrenList", []):
                text = fill_message(grand.get("message"))
                if text.startswith("Store at ") and "[raw storage" not in text:
                    writes.append(readable(text[len("Store at "):]))
        steps.append({"kind": "call", "label": readable(label), "detail": detail, "writes": writes[:8]})

    variables = []

    def flatten(nodes, prefix=""):
        for v in nodes:
            name = prefix + v.get("variableName", "")
            if v.get("childrenList"):
                flatten(v["childrenList"], name + ".")
            elif not NOISY_VARIABLES.match(name) and name not in contracts:
                variables.append({"name": name, "value": str(v.get("value"))})

    flatten(data.get("variables") or [])
    return {
        "assert": data.get("assertMessage", ""),
        "failed": failed,
        "steps": steps[:12],
        "variables": variables[:20],
    }


def spec_rule_docs(spec_text: str) -> dict:
    """`///` comment above each rule or invariant, keyed by name."""
    docs = {}
    lines = spec_text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"\s*(rule|invariant)\s+(\w+)", line)
        if not m:
            continue
        comment = []
        j = i - 1
        while j >= 0 and lines[j].strip().startswith("///"):
            comment.insert(0, lines[j].strip()[3:].strip())
            j -= 1
        docs[m.group(2)] = {"kind": m.group(1), "doc": " ".join(comment), "line": i + 1}
    return docs


def spec_assumptions(spec_text: str) -> dict:
    """Header comment (the spec's own statement of scope and assumptions) and the external calls it summarizes."""
    header = []
    for line in spec_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//") and not stripped.startswith("///"):
            header.append(stripped.lstrip("/").strip())
        elif stripped:
            break
    summaries = []
    in_methods = False
    for line in spec_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("methods"):
            in_methods = True
            continue
        if in_methods and stripped.startswith("}"):
            break
        m = re.match(r"function\s+(_\.)?(\w+)\(([^)]*)\)\s*external\s*=>\s*([^;]+);", stripped)
        if in_methods and m:
            target = m.group(4).strip()
            summaries.append({
                "function": m.group(2),
                "model": "NONDET" if target.startswith("NONDET") else target.split(" expect")[0],
            })
    requires = len(re.findall(r"^\s*require\b", spec_text, re.M))
    return {"header": " ".join(h for h in header if h), "summaries": summaries, "requires": requires}


def rule_source(spec_text: str, start: int, end: int) -> list[str]:
    lines = spec_text.splitlines()
    return lines[max(0, start - 1):min(len(lines), end)] if start else []


def collect_certora(out: Path, translations: dict) -> list[dict]:
    specs = []
    for report_dir in sorted(glob.glob(str(out / "certora" / "*" / "Reports"))):
        stem = Path(report_dir).parent.name
        status_files = glob.glob(f"{report_dir}/treeView/treeViewStatus_*.json")
        if not status_files:
            continue
        latest = max(status_files, key=lambda p: int(p.rsplit("_", 1)[1].split(".")[0]))
        tree = read_json(Path(latest)) or {}
        spec_file = tree.get("spec", "") or ""
        rules = tree.get("rules", [])
        spec_path = next(((r.get("jumpToDefinition") or {}).get("file") for r in rules
                          if (r.get("jumpToDefinition") or {}).get("file")), "")
        spec_text = read_text(Path(spec_path)) if spec_path else ""
        docs = spec_rule_docs(spec_text)
        conf = read_json(Path("certora/conf") / f"{stem}.conf") or {}
        contracts = {c.get("name", "") for c in tree.get("availableContracts", [])}
        pt = translations.get(stem, {})
        entries = []
        for rule in rules:
            name = rule.get("name", "")
            if name == "envfreeFuncsStaticCheck":
                continue  # the Prover's own consistency check of the methods block, not a property
            status = CERTORA_STATUS.get(rule.get("status", ""), "inconclusive")
            jump = rule.get("jumpToDefinition") or {}
            start = jump.get("start", {}).get("line", 0)
            end = jump.get("end", {}).get("line", 0)
            methods, sanity, cex = [], None, []
            for child in rule.get("children", []):
                child_status = CERTORA_STATUS.get(child.get("status", ""), "inconclusive")
                node_type = child.get("nodeType", "")
                if node_type == "SANITY" or child.get("name") == "rule_not_vacuous":
                    sanity = child_status
                    continue
                # A parametric rule has one child per function (METHOD_INSTANTIATION), an invariant one per proof
                # step; a plain rule may be split per assertion, which is not a function and is not listed.
                is_assertion = node_type in ("VIOLATED_ASSERT", "ASSERT")
                if not is_assertion:
                    methods.append({"name": child.get("name", ""), "status": child_status})
                if child_status == "failed" and len(cex) < 3:
                    for output in child.get("output") or []:
                        trace = counterexample(Path(report_dir) / "treeView" / output, contracts)
                        if trace:
                            trace["method"] = "" if is_assertion else child.get("name", "")
                            cex.append(trace)
                            break
            if status == "failed" and not cex:
                for output in rule.get("output") or []:
                    trace = counterexample(Path(report_dir) / "treeView" / output, contracts)
                    if trace:
                        cex.append(trace)
                        break
            info = docs.get(name, {})
            entries.append({
                "name": name,
                "kind": info.get("kind", "rule"),
                "status": status,
                "duration_s": rule.get("duration", 0),
                "doc_en": info.get("doc", ""),
                "doc_pt": pt.get(name, ""),
                "lines": [start, end],
                "source": rule_source(spec_text, start, end),
                "methods": methods,
                "sanity": sanity,
                "counterexamples": cex,
            })
        assumptions = spec_assumptions(spec_text)
        specs.append({
            "name": stem,
            "contract": tree.get("contract", ""),
            "spec": spec_path or spec_file,
            "conf": f"certora/conf/{stem}.conf",
            "status": "failed" if any(e["status"] == "failed" for e in entries)
            else "sanity" if any(e["status"] == "sanity" for e in entries)
            else "inconclusive" if any(e["status"] in ("inconclusive", "error") for e in entries)
            else "passed",
            "rules": entries,
            "assumptions": {
                **assumptions,
                "header_pt": pt.get("_header", ""),
                "loop_iter": conf.get("loop_iter", ""),
                "optimistic_loop": bool(conf.get("optimistic_loop")),
                "rule_sanity": conf.get("rule_sanity", ""),
                "solc": conf.get("solc", ""),
            },
        })
    return specs


# ------------------------------------------------------------------------------------------------------------ theme


def load_theme(report_cfg: dict, base: Path) -> dict:
    theme = json.loads(json.dumps(DEFAULT_THEME))
    path = report_cfg.get("theme")
    if not path:
        return theme
    theme_file = (base / path).resolve()
    user = tomllib.loads(theme_file.read_text())
    theme["name"] = user.get("name", theme["name"])
    theme["colors"].update(user.get("colors", {}))
    fonts = user.get("fonts", {})
    for key in ("heading", "body", "mono"):
        if fonts.get(key):
            theme["fonts"][key] = fonts[key]
    embedded = {}
    for family, file in (fonts.get("files") or {}).items():
        font_path = (theme_file.parent / file).resolve()
        if font_path.exists():
            embedded[family] = data_uri(font_path)
        else:
            print(f"sec report: font file not found, using the fallback: {font_path}")
    theme["fonts"]["files"] = embedded
    logo = user.get("logo", "")
    if logo:
        logo_path = (theme_file.parent / logo).resolve()
        if logo_path.exists():
            theme["logo"] = data_uri(logo_path)
        else:
            print(f"sec report: logo not found, using the text mark: {logo_path}")
    theme["logo_alt"] = user.get("logo_alt", "")
    return theme


def theme_css(theme: dict) -> str:
    c = theme["colors"]
    faces = "".join(
        f"@font-face{{font-family:'{family}';src:url({uri});font-display:swap;}}"
        for family, uri in theme["fonts"]["files"].items()
    )
    system = "system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif"
    heading = f"'{theme['fonts']['heading']}',{system}" if theme["fonts"]["heading"] else system
    body = f"'{theme['fonts']['body']}',{system}" if theme["fonts"]["body"] else system
    mono = (f"'{theme['fonts']['mono']}'," if theme["fonts"]["mono"] else "") + \
        "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
    light = ";".join(f"--{k.replace('_', '-')}:{v}" for k, v in c.items() if not k.startswith("dark_"))
    dark = ";".join(f"--{k[5:].replace('_', '-')}:{v}" for k, v in c.items() if k.startswith("dark_"))
    return (
        f"{faces}:root{{{light};--font-heading:{heading};--font-body:{body};--font-mono:{mono}}}"
        f"html.dark{{{dark}}}"
    )


# ------------------------------------------------------------------------------------------------------------ build


def build_report(ctx, config: dict, config_path: str, target: Path, collect_versions) -> int:
    out = ctx.out
    report_cfg = config.get("report", {})
    base = Path(config_path).resolve().parent if Path(config_path).exists() else Path.cwd()
    prefix = os.environ.get("SEC_SARIF_PREFIX", "").strip("/")
    translations = {}
    if report_cfg.get("translations_pt"):
        translations = tomllib.loads(read_text(base / report_cfg["translations_pt"]))

    runs = collect_runs(out)
    findings = collect_slither(out, prefix) + collect_wake(out, prefix)
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]) if f["severity"] in SEVERITY_ORDER else 9,
                                 f["file"], f["line"]))
    certora = collect_certora(out, translations)

    tools = []
    for tool, name in TOOL_NAMES.items():
        run = runs.get(tool)
        tools.append({
            "id": tool,
            "name": name,
            "status": run["status"] if run else "not_run",
            "duration_s": run["duration_s"] if run else None,
            "profile": run["profile"] if run else "",
            "reason": run["reason"] if run else "",
            "settings": run["settings"] if run else {},
        })

    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    data = {
        "meta": {
            "title": report_cfg.get("title", ""),
            "organization": report_cfg.get("organization", ""),
            "project": report_cfg.get("project", "") or Path.cwd().name,
            "classification": report_cfg.get("classification", ""),
            "language": report_cfg.get("language", "pt"),
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "profiles": sorted({t["profile"] for t in tools if t["profile"]}),
            "commit": os.environ.get("GITHUB_SHA", "") or git("rev-parse", "HEAD"),
            "branch": os.environ.get("GITHUB_REF_NAME", "") or git("rev-parse", "--abbrev-ref", "HEAD"),
            "repository": repository or git("config", "--get", "remote.origin.url"),
            "run_url": f"{server}/{repository}/actions/runs/{run_id}" if repository and run_id else "",
            "image": os.environ.get("SEC_IMAGE", ""),
            "working_directory": prefix or ".",
        },
        "versions": [{"tool": n, "version": v} for n, v, _ in collect_versions() if n != "certora-src"],
        "tools": tools,
        "findings": findings,
        "foundry": collect_foundry(out),
        "echidna": collect_echidna(out),
        "medusa": collect_medusa(out),
        "halmos": collect_halmos(out),
        "certora": certora,
    }
    theme = load_theme(report_cfg, base)

    template = (HERE / "report_template.html").read_text()
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    page = (template
            .replace("/*__THEME_CSS__*/", theme_css(theme))
            .replace("\"__THEME__\"", json.dumps({"logo": theme["logo"], "logo_alt": theme["logo_alt"],
                                                  "name": theme["name"]}))
            .replace("\"__DATA__\"", payload))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(page)

    rules = [r for s in certora for r in s["rules"]]
    print(f"sec report: {target} ({target.stat().st_size // 1024} KB) - "
          f"{len(findings)} findings, {len(rules)} Certora rules, "
          f"{sum(1 for t in tools if t['status'] != 'not_run')} tools with results")
    return 0
