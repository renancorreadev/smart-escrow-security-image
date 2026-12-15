"""Checks a `sec report` HTML file in CI: the template was filled, and the embedded data says what it should.

    python3 check_report.py report.html --tools slither,wake,...      every listed tool ran and passed
    python3 check_report.py report.html --counterexample              a violated Certora rule has a translated trace
"""

import argparse
import json
import re
import sys

parser = argparse.ArgumentParser()
parser.add_argument("report")
parser.add_argument("--tools", default="", help="comma-separated tools that must have passed")
parser.add_argument("--counterexample", action="store_true")
args = parser.parse_args()

html = open(args.report, encoding="utf-8").read()
errors = []
for placeholder in ('"__DATA__"', '"__THEME__"', "/*__THEME_CSS__*/"):
    if placeholder in html:
        errors.append(f"template placeholder left unfilled: {placeholder}")
if re.search(r"""(src|href)=["']https?://""", html) or "@import" in html:
    errors.append("the report must not load anything from the network")

match = re.search(r"const DATA = (\{.*?\});\nconst THEME", html, re.S)
if not match:
    sys.exit("no embedded data found")
data = json.loads(match.group(1))
status = {t["id"]: t["status"] for t in data["tools"]}

for tool in filter(None, args.tools.split(",")):
    if status.get(tool) != "passed":
        errors.append(f"{tool}: expected passed, got {status.get(tool)}")
if args.tools:
    if not data["certora"] or not all(r["status"] == "passed" for s in data["certora"] for r in s["rules"]):
        errors.append("certora: expected every rule proved")
    if not all(r["doc_en"] for s in data["certora"] for r in s["rules"]):
        errors.append("certora: every rule needs its /// description")
    if "foundry" in args.tools and not data["foundry"]["tests"]:
        errors.append("foundry: no test parsed from the log")
    if "echidna" in args.tools and not data["echidna"]["campaigns"]:
        errors.append("echidna: no campaign parsed from the log")
    if "medusa" in args.tools and not data["medusa"]["tests"]:
        errors.append("medusa: no test parsed from the log")
    if "halmos" in args.tools and not data["halmos"]["properties"]:
        errors.append("halmos: no property parsed from the log")

if args.counterexample:
    traces = [c for s in data["certora"] for r in s["rules"] if r["status"] == "failed" for c in r["counterexamples"]]
    if not traces:
        errors.append("certora: no counterexample for the violated rules")
    elif not any(c["failed"] and len(c["failed"]["evaluated"]["operands"]) >= 2 for c in traces):
        errors.append("certora: no counterexample with the failed assertion and both sides evaluated")
    if not any(t["status"] == "failed" and t["sequence"] for t in data["foundry"]["tests"]):
        errors.append("foundry: the failing test has no call sequence")

for error in errors:
    print(f"::error title=sec report::{error}")
if errors:
    sys.exit(1)
rules = sum(len(s["rules"]) for s in data["certora"])
print(f"report ok: {len(data['tools'])} tools, {rules} Certora rules, {len(data['findings'])} findings")
