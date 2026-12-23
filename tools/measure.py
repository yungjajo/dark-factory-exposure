"""Measure stage-4 against the stage-4 simulator and log the result.

Plays every `world_4.PROFILES` quarter for the chosen seeds against the service in this
checkout's `stage-4/`, audits each played quarter with `world_4.audit` and scores it with
`held.quarter_score` against `start_loss`: the loss of the version tagged
`hackathon-submission` on the same quarter. That version's `stage-4/` is taken with
`git archive` into the cache directory and its losses are cached there, so it is played once
per (profile, seed).

Run it in WSL2 (Linux), not on Windows: there `POST /plans` sometimes takes more than the 1 s
limit for reasons that have nothing to do with the code. The cache and every service's
DATA_DIR are kept on the Linux file system (`~/.cache/...`), never under /mnt. See
tools/README.md.

    python3 tools/measure.py --quick                  seed 1
    python3 tools/measure.py --full                   seeds 1-5
    python3 tools/measure.py --holdout                seeds 101-105, kept out of the log
    python3 tools/measure.py --seed N                 one seed
    options: --hypothesis TEXT, --no-log, --sim DIR

Every run except --holdout (and --no-log) appends one entry to experiments.jsonl. Holdout
results are written to the cache directory only.

The simulator (world_4.py, held.py) is read from --sim, the environment variable EXPOSURE_SIM
or the default path below; it is never copied into the repo. It needs httpx.
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import io
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

if importlib.util.find_spec("httpx") is None:
    sys.exit("measure.py needs httpx, which this Python does not have. Install it with:\n"
             f"    \"{sys.executable}\" -m pip install httpx")

import httpx  # noqa: E402  pylint: disable=wrong-import-position

sys.dont_write_bytecode = True      # leave no __pycache__ in the simulator's directory

REPO = pathlib.Path(__file__).resolve().parents[1]
JOURNAL = REPO / "experiments.jsonl"
BASELINE_TAG = "hackathon-submission"
DEFAULT_SIM = pathlib.Path("/mnt/c/Users/albar/Projekty/dark-factory/starfield-buildathon-2026"
                           "/challenges/exposure/test")
CACHE = pathlib.Path(os.environ.get("MEASURE_CACHE") or
                     pathlib.Path.home() / ".cache" / "dark-factory-exposure" / "measure")
MODES = {"quick": [1], "full": [1, 2, 3, 4, 5], "holdout": [101, 102, 103, 104, 105]}
HEALTH_WAIT = 30.0      # seconds a fresh service may take to answer /health


# --- git --------------------------------------------------------------------------------

def git(*args: str, cwd: pathlib.Path = REPO) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


def stage4_dirty() -> bool:
    """Whether stage-4/ differs from HEAD. The checkout is shared with Windows git, which
    writes CRLF (core.autocrlf=true there): compare the same way, or every file looks changed."""
    return bool(git("-c", "core.autocrlf=true", "status", "--porcelain", "--", "stage-4"))


def baseline_tree() -> tuple[str, pathlib.Path]:
    """The tagged commit and its `stage-4/`, taken once with `git archive` into the cache."""
    commit = git("rev-parse", f"{BASELINE_TAG}^{{commit}}")
    tree = CACHE / f"baseline-{commit[:12]}"
    if not (tree / "stage-4" / "app" / "__main__.py").is_file():
        archive = subprocess.run(["git", "archive", "--format=tar", commit, "stage-4"],
                                 cwd=REPO, check=True, capture_output=True).stdout
        partial = CACHE / f"baseline-{commit[:12]}.partial"
        shutil.rmtree(partial, ignore_errors=True)
        partial.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(partial, filter="data")
        shutil.rmtree(tree, ignore_errors=True)
        partial.rename(tree)
    return commit, tree


def on_linux_fs(path: pathlib.Path, what: str) -> None:
    """Refuse a path that is not on the Linux file system (a Windows drive under /mnt)."""
    resolved = path.resolve()
    if resolved.parts[:2] == ("/", "mnt"):
        sys.exit(f"{what} must be on the Linux file system, not {resolved} "
                 "(set MEASURE_CACHE to a directory under ~)")


# --- the service ------------------------------------------------------------------------

def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Service:
    """`python -m app` from a stage-4 directory, on a free port with a fresh DATA_DIR;
    stopped and its data removed on exit, whatever happened."""

    def __init__(self, stage_dir: pathlib.Path, label: str):
        self.stage_dir, self.label = stage_dir, label
        self.proc = self.root = self.log = None
        self.url = ""

    def __enter__(self) -> "Service":
        runs = CACHE / "run"
        runs.mkdir(parents=True, exist_ok=True)
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="exposure-measure-", dir=runs))
        data = self.root / "data"
        data.mkdir()
        port = free_port()
        self.url = f"http://127.0.0.1:{port}"
        env = {**os.environ, "PORT": str(port), "DATA_DIR": str(data),
               "PYTHONDONTWRITEBYTECODE": "1"}
        self.log = open(self.root / "service.log", "w+b")  # noqa: SIM115
        try:
            self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=self.stage_dir,
                                         env=env, stdout=self.log, stderr=subprocess.STDOUT)
            self.wait_healthy()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def wait_healthy(self) -> None:
        deadline = time.monotonic() + HEALTH_WAIT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.label} service exited with {self.proc.returncode}:"
                                   f"\n{self.tail()}")
            try:
                if httpx.get(f"{self.url}/health", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"{self.label} service not healthy in {HEALTH_WAIT:g} s:\n"
                           f"{self.tail()}")

    def tail(self) -> str:
        self.log.flush()
        self.log.seek(0)
        return self.log.read().decode(errors="replace")[-2000:]

    def __exit__(self, *_exc) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)
        if self.log is not None:
            self.log.close()
        if self.root is not None:
            # Windows may hold the files of a process that has just exited for a moment
            for _ in range(20):
                shutil.rmtree(self.root, ignore_errors=True)
                if not self.root.exists():
                    break
                time.sleep(0.25)


# --- playing ----------------------------------------------------------------------------

def load_sim(sim_dir: pathlib.Path):
    if not (sim_dir / "world_4.py").is_file() or not (sim_dir / "held.py").is_file():
        sys.exit(f"no world_4.py / held.py in {sim_dir} (set --sim or EXPOSURE_SIM)")
    sys.path.insert(0, str(sim_dir))
    import held  # pylint: disable=import-outside-toplevel
    import world_4  # pylint: disable=import-outside-toplevel
    return world_4, held


LATE_TRIES = 3          # a quarter that only answered late is played at most this many times


def is_late(sim, error: Exception) -> bool:
    """Whether `error` is only a response past the 1 s limit: the simulator's `Http` raises
    `WorldError("<METHOD> <path>: no response within 1 s")` for it and for nothing else."""
    return isinstance(error, sim.WorldError) and ": no response within " in str(error)


def play_once(sim, url: str, profile: str, seed: int) -> dict:
    """One quarter, as `held.score` plays it; an error is recorded in `broke`, and `late`
    says whether it was only a late answer."""
    service = sim.Http(url)
    entry = {"profile": profile, "seed": seed}
    started = time.monotonic()
    try:
        played = sim.World(sim.make_quarter(seed, profile=profile), service, 4)
        played.play()
        sim.audit(played)
        entry["loss"] = played.result.loss
    except Exception as error:  # pylint: disable=broad-exception-caught
        entry.update(loss=None, broke=f"{type(error).__name__}: {error}"[:300],
                     late=is_late(sim, error))
    finally:
        service.close()
    entry.update(calls=service.calls, slowest_seconds=round(service.slowest, 3),
                 seconds=round(time.monotonic() - started, 1))
    return entry


def play(sim, url: str, profile: str, seed: int, retries: list) -> dict:
    """A quarter, played again (each time from a reset) when it failed only by a late answer,
    up to LATE_TRIES times in all; every repeat is added to `retries`. Late every time:
    score 0, marked LATE. A broken rule or misreport is never played again."""
    for attempt in range(1, LATE_TRIES + 1):
        entry = play_once(sim, url, profile, seed)
        entry["late_answers"] = attempt - 1 + bool(entry.get("late"))
        if not entry.get("late"):
            entry.pop("late", None)
            return entry
        if attempt < LATE_TRIES:
            retries.append({"profile": profile, "seed": seed, "attempt": attempt,
                            "error": entry["broke"]})
            print(f"  {profile:12} seed {seed:4}: late ({entry['broke']}), "
                  f"playing again ({attempt + 1}/{LATE_TRIES})", flush=True)
    entry["broke"] = f"LATE x{LATE_TRIES}: {entry['broke']}"
    return entry


def start_losses(sim, quarters: list[tuple[str, int]], retries: list) -> dict:
    """The tagged version's loss on each quarter, from the cache or played now."""
    commit, tree = baseline_tree()
    path = CACHE / f"start_loss-{commit[:12]}.json"
    cache = json.loads(path.read_text()) if path.is_file() else {}
    missing = [(p, s) for p, s in quarters if f"{p}|{s}" not in cache]
    if missing:
        print(f"start_loss: playing {len(missing)} quarter(s) on {BASELINE_TAG} "
              f"({commit[:7]})", flush=True)
        with Service(tree / "stage-4", "baseline") as service:
            for profile, seed in missing:
                got = play(sim, service.url, profile, seed, retries)
                if got["loss"] is None:
                    sys.exit(f"{BASELINE_TAG} broke on {profile} seed {seed}: {got['broke']}")
                print(f"  baseline {profile:12} seed {seed:4}: loss {got['loss']}  "
                      f"slowest {got['slowest_seconds']:.3f} s  ({got['seconds']} s)",
                      flush=True)
                cache[f"{profile}|{seed}"] = got["loss"]
                path.write_text(json.dumps(cache, indent=1, sort_keys=True))
    return {(p, s): cache[f"{p}|{s}"] for p, s in quarters}


# --- results ----------------------------------------------------------------------------

def change_pct(loss, start_loss: int):
    """The quarter's loss against `start_loss` in percent, signed and not clipped (negative: a
    lower loss); None for a quarter that broke."""
    return None if loss is None else round(100 * (loss - start_loss) / start_loss, 3)


def outcome(loss, reference: int) -> str:
    """better / worse / equal against a reference loss; a broken quarter is worse."""
    if loss is None or loss > reference:
        return "worse"
    return "better" if loss < reference else "equal"


def summarize(held, runs: list[dict], starts: dict, profiles) -> dict:
    """The score is the mean of `held.quarter_score` over the quarters (a broken quarter
    scores 0), as `held.score` works it out, and each profile's score the mean over its
    quarters; never a score of summed losses. Every quarter is kept with its signed change."""
    for run in runs:
        run["start_loss"] = starts[(run["profile"], run["seed"])]
        run["score"] = 0.0 if run["loss"] is None else \
            held.quarter_score(run["loss"], run["start_loss"])
        run["change_pct"] = change_pct(run["loss"], run["start_loss"])
        run["outcome"] = outcome(run["loss"], run["start_loss"])
    per = {}
    for profile in profiles:
        mine = [r for r in runs if r["profile"] == profile]
        losses = [r["loss"] for r in mine]
        changes = [r["change_pct"] for r in mine]
        per[profile] = {
            "loss": None if None in losses else sum(losses),
            "start_loss": sum(r["start_loss"] for r in mine),
            "score": round(sum(r["score"] for r in mine) / len(mine), 1),
            "change_pct_mean": None if None in changes else round(sum(changes) / len(changes), 3),
            "slowest_seconds": max(r["slowest_seconds"] for r in mine),
            "late_answers": sum(r["late_answers"] for r in mine),
            "late": any(r.get("broke", "").startswith("LATE") for r in mine)}
    # worst: the one profile with the lowest score; null when two or more share it
    lowest = min(v["score"] for v in per.values())
    tied = [p for p, v in per.items() if v["score"] == lowest]
    worst = tied[0] if len(tied) == 1 else None
    slowest = max(runs, key=lambda r: r["slowest_seconds"])
    # worst quarter: a broken one first, else the highest signed change
    worst_q = max(runs, key=lambda r: (r["loss"] is None, r["change_pct"] or 0.0))
    return {
        "score": round(sum(r["score"] for r in runs) / len(runs), 1),
        "profiles": per, "worst_profile": worst,
        "counts": {k: sum(r["outcome"] == k for r in runs) for k in ("better", "worse", "equal")},
        "worst_quarter": {"profile": worst_q["profile"], "seed": worst_q["seed"],
                          "score": worst_q["score"], "change_pct": worst_q["change_pct"]},
        "quarters": [{"profile": r["profile"], "seed": r["seed"], "loss": r["loss"],
                      "start_loss": r["start_loss"], "score": r["score"],
                      "change_pct": r["change_pct"], "outcome": r["outcome"],
                      "slowest_seconds": r["slowest_seconds"],
                      "late_answers": r["late_answers"],
                      **({"broke": r["broke"]} if "broke" in r else {})} for r in runs],
        "broken": [{"profile": r["profile"], "seed": r["seed"], "error": r["broke"]}
                   for r in runs if "broke" in r],
        # seconds: the slowest answer that came in time; late_answers: those past the 1 s
        # limit (not timed), each followed by a repeat of the quarter or a LATE
        "slowest": {"seconds": slowest["slowest_seconds"], "profile": slowest["profile"],
                    "seed": slowest["seed"],
                    "late_answers": sum(r["late_answers"] for r in runs)}}


def journal() -> list[dict]:
    if not JOURNAL.is_file():
        return []
    return [json.loads(line) for line in JOURNAL.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def log_entry(mode: str, seeds: list[int], hypothesis: str, summary: dict,
              retries: list) -> dict:
    past = journal()
    # before: the last logged result on the same seeds; with none, the tagged version (0.0)
    before = next((e["after"] for e in reversed(past) if e.get("seeds") == seeds), 0.0)
    dirty = stage4_dirty()
    entry = {
        "id": f"E{len(past):02d}",
        "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": git("rev-parse", "--short", "HEAD") + ("+dirty" if dirty else ""),
        "hypothesis": hypothesis, "mode": mode, "seeds": seeds,
        "before": before, "after": summary["score"],
        "worst_profile": summary["worst_profile"],
        "broken": summary["broken"],
        "late_retries": retries,
        "slowest": summary["slowest"],
        "profiles": {p: {"score": v["score"], "loss": v["loss"],
                         "start_loss": v["start_loss"], "change_pct_mean": v["change_pct_mean"]}
                     for p, v in summary["profiles"].items()},
        # against the tagged version, quarter by quarter (change_pct signed, not clipped)
        "counts": summary["counts"], "worst_quarter": summary["worst_quarter"],
        "quarters": summary["quarters"]}
    with JOURNAL.open("a", encoding="utf-8", newline="\n") as out:
        out.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def table(summary: dict) -> str:
    rows = ["| profile | loss | start_loss | score | mean change % | slowest (s) | late (> 1 s) |",
            "|---|---:|---:|---:|---:|---:|---:|"]
    for profile, v in summary["profiles"].items():
        loss = ("LATE" if v["late"] else "broke") if v["loss"] is None else f"{v['loss']:,}"
        change = "-" if v["change_pct_mean"] is None else f"{v['change_pct_mean']:+.2f}"
        rows.append(f"| {profile} | {loss} | {v['start_loss']:,} | {v['score']:.1f} | "
                    f"{change} | {v['slowest_seconds']:.3f} | {v['late_answers']} |")
    c, w = summary["counts"], summary["worst_quarter"]
    change = "broke" if w["change_pct"] is None else f"{w['change_pct']:+.2f} %"
    rows += ["", f"quarters vs {BASELINE_TAG}: {c['better']} better, {c['worse']} worse, "
                 f"{c['equal']} equal; worst {w['profile']} seed {w['seed']} "
                 f"(score {w['score']:.1f}, loss {change})"]
    return "\n".join(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--quick", action="store_true", help="seed 1")
    which.add_argument("--full", action="store_true", help="seeds 1-5")
    which.add_argument("--holdout", action="store_true", help="seeds 101-105, not logged")
    which.add_argument("--seed", type=int, help="one seed")
    parser.add_argument("--hypothesis", default="", help="what this change should improve")
    parser.add_argument("--no-log", action="store_true", help="do not append to the journal")
    parser.add_argument("--sim", type=pathlib.Path,
                        default=pathlib.Path(os.environ.get("EXPOSURE_SIM") or DEFAULT_SIM))
    args = parser.parse_args()

    if os.name == "nt":
        sys.exit("run measure.py in WSL2, not on Windows (see tools/README.md)")
    on_linux_fs(CACHE, "the cache (and every DATA_DIR in it)")

    mode = "seed" if args.seed is not None else \
        next(m for m in MODES if getattr(args, m))
    seeds = [args.seed] if args.seed is not None else MODES[mode]
    sim, held = load_sim(args.sim)
    quarters = [(p, s) for s in seeds for p in sim.PROFILES]

    baseline_retries, retries = [], []
    starts = start_losses(sim, quarters, baseline_retries)
    runs = []
    with Service(REPO / "stage-4", "candidate") as service:
        for profile, seed in quarters:
            run = play(sim, service.url, profile, seed, retries)
            shown = run["broke"] if run["loss"] is None else f"loss {run['loss']}"
            print(f"  {profile:12} seed {seed:4}: {shown}  start {starts[(profile, seed)]}  "
                  f"slowest {run['slowest_seconds']:.3f} s  ({run['seconds']} s)", flush=True)
            runs.append(run)

    summary = summarize(held, runs, starts, sim.PROFILES)
    print(f"\n{mode} {seeds}: score {summary['score']:.1f}, worst {summary['worst_profile']}, "
          f"slowest {summary['slowest']['seconds']:.3f} s "
          f"(late {summary['slowest']['late_answers']}), broken {len(summary['broken'])}, "
          f"late_retries {len(retries)} (baseline {len(baseline_retries)})")
    print(table(summary))

    if mode == "holdout":
        out = CACHE / "holdout"
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"{datetime.datetime.now():%Y%m%d-%H%M%S}.json"
        path.write_text(json.dumps({"commit": git("rev-parse", "--short", "HEAD"),
                                    "runs": runs, "late_retries": retries,
                                    "baseline_late_retries": baseline_retries, **summary}, indent=1))
        print(f"holdout written to {path} (not logged)")
    elif not args.no_log:
        tagged = [{**r, "version": "baseline"} for r in baseline_retries] + \
            [{**r, "version": "candidate"} for r in retries]
        entry = log_entry(mode, seeds, args.hypothesis, summary, tagged)
        print(f"logged {entry['id']} to {JOURNAL.name}")


if __name__ == "__main__":
    main()
