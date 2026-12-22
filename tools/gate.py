"""The acceptance gate: PRZYJĘTE or NIE PRZYJĘTE for one measured run of stage-4.

    python tools/gate.py --run-tests                    run the stage-4 tests, save the result
    python tools/gate.py ENTRY --tests FILE [--against REF] [--record]

ENTRY is the `id` of a line in experiments.jsonl (E05, ...), or `last`. REF is the
reference it must beat: `tag` (default: the version tagged hackathon-submission, whose loss on
each quarter is the entry's `start_loss`) or the `id` of another entry measured on the same
quarters. FILE is the JSON that `--run-tests` wrote for the entry's commit.

PRZYJĘTE only when every criterion holds (DECISIONS.md):

  1. 0 broken rules: no quarter of the entry broke a rule, misreported or answered late
  2. every stage-4 test passes, run on the entry's commit with stage-4/ unchanged
  3. the mean score (mean of held.quarter_score per quarter) is higher than the reference's
  4. at least 14 of the 20 quarters (seeds 1-5, four profiles) have a lower loss than the
     reference's on the same quarter
  5. no profile is worse on average: its mean score is not lower than the reference's and its
     mean signed change of loss against the reference (not clipped to 0) is not above 0
  6. every answer under 0.7 s: the slowest answer < 0.7 s and no late answer (none retried)

Anything missing (no per-quarter data, a quick run, no test result, another commit, a dirty
checkout) is "brak danych" and the verdict is NIE PRZYJĘTE. Exit status: 0 for PRZYJĘTE,
1 otherwise. --record writes the verdict into the entry's line as `gate`.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
JOURNAL = REPO / "experiments.jsonl"
SEEDS = [1, 2, 3, 4, 5]
PROFILES = 4
MIN_BETTER = 14
MAX_SECONDS = 0.7
RESULTS = pathlib.Path(os.environ.get("GATE_CACHE") or
                       pathlib.Path.home() / ".cache" / "dark-factory-exposure" / "gate")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, check=True, capture_output=True,
                          text=True).stdout.strip()


def stage4_dirty() -> bool:
    return bool(git("-c", "core.autocrlf=true", "status", "--porcelain", "--", "stage-4"))


def quarter_score(loss: int, start_loss: int) -> float:
    """As held.quarter_score: the share of the way from start_loss to no loss, within 0..100."""
    return round(100 * min(1.0, max(0.0, (start_loss - loss) / start_loss)), 1)


# --- tests ------------------------------------------------------------------------------

def run_tests() -> pathlib.Path:
    """Run the stage-4 suite once and save its result for this commit."""
    commit, dirty = git("rev-parse", "HEAD"), stage4_dirty()
    started = datetime.datetime.now().astimezone()
    proc = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"],
                          cwd=REPO / "stage-4", capture_output=True, text=True)
    log = proc.stdout + proc.stderr
    ran = re.search(r"^Ran (\d+) tests? in", log, re.M)
    fail = re.search(r"^FAILED \((.*)\)$", log, re.M)
    counts = dict(re.findall(r"(\w+)=(\d+)", fail.group(1))) if fail else {}
    ok = re.search(r"^OK( \(.*\))?$", log, re.M)
    result = {"commit": commit, "dirty": dirty, "date": started.isoformat(timespec="seconds"),
              "python": sys.version.split()[0], "ran": int(ran.group(1)) if ran else None,
              "failures": int(counts.get("failures", 0)), "errors": int(counts.get("errors", 0)),
              "ok": bool(ok) and proc.returncode == 0 and ran is not None,
              "failed_tests": re.findall(r"^(?:FAIL|ERROR): (.+)$", log, re.M)}
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"tests-{commit[:12]}{'-dirty' if dirty else ''}.json"
    path.write_text(json.dumps(result, indent=1), encoding="utf-8")
    (path.with_suffix(".log")).write_text(log, encoding="utf-8")
    print(f"{'OK' if result['ok'] else 'FAILED'}: {result['ran']} tests, "
          f"{result['failures']} failures, {result['errors']} errors; written to {path}")
    return path


# --- the verdict ------------------------------------------------------------------------

def journal() -> list[dict]:
    return [json.loads(line) for line in JOURNAL.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def find(entries: list[dict], ident: str) -> dict | None:
    if ident == "last":
        return entries[-1] if entries else None
    return next((e for e in entries if e.get("id") == ident), None)


def evaluate(entry: dict, ref: dict | None, ref_name: str, tests: dict | None) -> dict:
    checks = []

    def add(name, state, detail):           # state: True, False or None (brak danych)
        checks.append({"criterion": name, "ok": state, "detail": detail})

    quarters = entry.get("quarters")
    full = (entry.get("seeds") == SEEDS and isinstance(quarters, list)
            and len(quarters) == len(SEEDS) * PROFILES)

    # 1. broken rules
    broken = entry.get("broken")
    if broken is None:
        add("0 złamanych reguł", None, "brak pola broken")
    else:
        add("0 złamanych reguł", not broken,
            f"{len(broken)} złamanych" + (f": {broken[0]['profile']} seed {broken[0]['seed']}"
                                         if broken else ""))

    # 2. tests
    commit = str(entry.get("commit", ""))
    if tests is None:
        add("wszystkie testy przechodzą", None, "brak wyniku testów (--tests)")
    elif "+dirty" in commit or tests.get("dirty"):
        add("wszystkie testy przechodzą", None, "pomiar lub testy na zmienionym stage-4/")
    elif not commit or not tests.get("commit", "").startswith(commit):
        add("wszystkie testy przechodzą", None,
            f"testy z innego commitu ({tests.get('commit', '?')[:12]} vs {commit})")
    else:
        add("wszystkie testy przechodzą", bool(tests.get("ok")),
            f"{tests.get('ran')} testów, {tests.get('failures')} failures, "
            f"{tests.get('errors')} errors")

    # reference losses per quarter
    ref_loss = None
    if full:
        if ref is None:
            ref_loss = {(q["profile"], q["seed"]): q["start_loss"] for q in quarters}
        elif isinstance(ref.get("quarters"), list) and ref.get("seeds") == SEEDS:
            ref_loss = {(q["profile"], q["seed"]): q["loss"] for q in ref["quarters"]}
            if any(v is None for v in ref_loss.values()) or \
                    set(ref_loss) != {(q["profile"], q["seed"]) for q in quarters}:
                ref_loss = None
    if not full:
        why = "brak strat per kwartał dla seedów 1-5 (wymagany --full po zmianie measure.py)"
    elif ref_loss is None:
        why = f"odniesienie {ref_name} bez pełnych strat per kwartał"
    else:
        why = None

    if why:
        for name in ("średni wynik wyższy", f"min. {MIN_BETTER} z 20 kwartałów lepszych",
                     "żaden profil średnio gorszy"):
            add(name, None, why)
    else:
        rows = []
        for q in quarters:
            r = ref_loss[(q["profile"], q["seed"])]
            start = q["start_loss"]
            loss = q["loss"]
            rows.append({"profile": q["profile"], "seed": q["seed"],
                         "score": 0.0 if loss is None else quarter_score(loss, start),
                         "ref_score": quarter_score(r, start),
                         "change": None if loss is None else 100 * (loss - r) / r,
                         "outcome": "worse" if loss is None or loss > r else
                         "better" if loss < r else "equal"})
        mean = sum(x["score"] for x in rows) / len(rows)
        ref_mean = sum(x["ref_score"] for x in rows) / len(rows)
        add("średni wynik wyższy", round(mean, 1) > round(ref_mean, 1),
            f"{mean:.1f} vs {ref_mean:.1f} ({ref_name})")
        counts = {k: sum(x["outcome"] == k for x in rows) for k in ("better", "worse", "equal")}
        add(f"min. {MIN_BETTER} z 20 kwartałów lepszych", counts["better"] >= MIN_BETTER,
            f"{counts['better']} lepszych, {counts['worse']} gorszych, {counts['equal']} równych")
        worse = []
        detail = []
        for profile in sorted({x["profile"] for x in rows}):
            mine = [x for x in rows if x["profile"] == profile]
            s = sum(x["score"] for x in mine) / len(mine)
            rs = sum(x["ref_score"] for x in mine) / len(mine)
            ch = None if any(x["change"] is None for x in mine) else \
                sum(x["change"] for x in mine) / len(mine)
            detail.append(f"{profile} {s:.1f} vs {rs:.1f}, "
                          + ("broke" if ch is None else f"{ch:+.2f} %"))
            if round(s, 1) < round(rs, 1) or ch is None or ch > 0:
                worse.append(profile)
        add("żaden profil średnio gorszy", not worse,
            ("gorsze: " + ", ".join(worse) + "; " if worse else "") + "; ".join(detail))

    # 6. answers
    slowest = entry.get("slowest") or {}
    if "seconds" not in slowest or "late_answers" not in slowest:
        add(f"odpowiedzi < {MAX_SECONDS} s", None, "brak czasu odpowiedzi")
    else:
        late = slowest["late_answers"]      # every late answer of the entry, retried or not
        add(f"odpowiedzi < {MAX_SECONDS} s", slowest["seconds"] < MAX_SECONDS and late == 0,
            f"najwolniejsza {slowest['seconds']:.3f} s, spóźnionych {late}")

    accepted = all(c["ok"] is True for c in checks)
    return {"verdict": "PRZYJĘTE" if accepted else "NIE PRZYJĘTE", "against": ref_name,
            "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "tests_commit": None if tests is None else tests.get("commit"),
            "checks": checks}


def record(ident: str, verdict: dict) -> None:
    lines = JOURNAL.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        if line.strip():
            entry = json.loads(line)
            if entry.get("id") == ident:
                entry["gate"] = verdict
                line = json.dumps(entry, ensure_ascii=False)
        out.append(line)
    JOURNAL.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("entry", nargs="?", help="experiments.jsonl id, or last")
    parser.add_argument("--against", default="tag", help="tag (default) or an entry id")
    parser.add_argument("--tests", type=pathlib.Path, help="JSON written by --run-tests")
    parser.add_argument("--run-tests", action="store_true", help="run the stage-4 tests")
    parser.add_argument("--record", action="store_true", help="write the verdict to the entry")
    args = parser.parse_args()
    if args.run_tests:
        path = run_tests()
        if not args.entry:
            return
        args.tests = args.tests or path
    if not args.entry:
        parser.error("give an entry id (or --run-tests)")
    entries = journal()
    entry = find(entries, args.entry)
    if entry is None:
        sys.exit(f"no entry {args.entry} in {JOURNAL.name}")
    ref = None
    if args.against != "tag":
        ref = find(entries, args.against)
        if ref is None:
            sys.exit(f"no entry {args.against} in {JOURNAL.name}")
    tests = None
    if args.tests is not None and args.tests.is_file():
        tests = json.loads(args.tests.read_text(encoding="utf-8"))
    ref_name = "hackathon-submission" if ref is None else ref["id"]
    verdict = evaluate(entry, ref, ref_name, tests)
    print(f"{entry['id']} ({entry.get('commit')}) against {ref_name}: {verdict['verdict']}")
    for c in verdict["checks"]:
        mark = {True: "ok  ", False: "NIE ", None: "brak"}[c["ok"]]
        print(f"  [{mark}] {c['criterion']}: {c['detail']}")
    if args.record:
        record(entry["id"], verdict)
        print(f"recorded in {JOURNAL.name} under {entry['id']}.gate")
    sys.exit(0 if verdict["verdict"] == "PRZYJĘTE" else 1)


if __name__ == "__main__":
    main()
