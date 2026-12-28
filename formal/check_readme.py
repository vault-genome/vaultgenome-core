#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Hold the verdict tables of README.md to the recorded run.

    python3 formal/check_readme.py
    python3 formal/check_readme.py --readme README.md --recorded results/proverif-<stamp>.txt

Every row of the README that names a model —

    | `name.pv` | what changes | verdict | verdict | ...

— is held, cell by cell, to the RESULT lines the recorded run has for that model, in the order
the tool printed them: `true`, `false`, or `not proved` for the tool's "cannot be proved". A cell
may say more after its verdict ("false (below)"), and `(vacuous)` stands for a `true` that the
text explains. The second line the tool prints for an injective query that fails ("RESULT (even
...)", "RESULT (but ...)") is not a verdict of its own and has no cell. Every model of the
recorded run must have a row, and every row a model.
"""
import argparse
import pathlib
import re
import sys

from check_results import HERE, MODEL_HEADER, RECORDED

ROW = re.compile(r"^\| `([a-z0-9-]+\.pv)` \|")


def run_verdicts(text):
    """{model: [verdict]} from a run's output with ### headers."""
    out, current = {}, None
    for line in text.splitlines():
        m = MODEL_HEADER.match(line.strip())
        if m:
            current = m.group(1)
            out.setdefault(current, [])
            continue
        if current is None or not line.startswith("RESULT") or line.startswith("RESULT ("):
            continue
        line = line.rstrip()
        if line.endswith("is true."):
            out[current].append("true")
        elif line.endswith("is false."):
            out[current].append("false")
        else:
            out[current].append("not proved")
    return out


def readme_verdicts(text):
    """[(model, [verdict])] from the rows of the README that name a model, in order."""
    rows = []
    for line in text.splitlines():
        m = ROW.match(line)
        if not m:
            continue
        words = []
        for cell in [c.strip() for c in line.strip().strip("|").split("|")][2:]:
            cell = cell.replace("*", "").strip()
            if cell.startswith("not proved"):
                words.append("not proved")
            elif cell.startswith("(vacuous)"):
                words.append("true")
            else:
                words.append(cell.split()[0] if cell else "")
        rows.append((m.group(1), words))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--readme", default=str(HERE / "README.md"), help="the README to hold to the run")
    ap.add_argument("--recorded", default=str(RECORDED), help="the recorded run")
    args = ap.parse_args()
    want = run_verdicts(pathlib.Path(args.recorded).read_text(encoding="utf-8", errors="replace"))
    rows = readme_verdicts(pathlib.Path(args.readme).read_text(encoding="utf-8"))
    bad = 0
    seen = {}
    for model, words in rows:
        seen[model] = seen.get(model, 0) + 1
        if want.get(model) != words:
            bad += 1
            print(f"MISMATCH {model}")
            print("  README:  ", words)
            print("  recorded:", want.get(model))
    twice = sorted(m for m, n in seen.items() if n > 1)
    missing = sorted(m for m in want if m not in seen)
    print(f"rows of the README held to the recorded run: {len(rows)}; identical: {len(rows) - bad}")
    if twice:
        print("models with more than one row:", twice)
    if missing:
        print("models of the recorded run with no row:", missing)
    return 0 if not bad and not twice and not missing else 1


if __name__ == "__main__":
    sys.exit(main())
