import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from harness import filters, labels, ordinary, report, results, scenarios, taxonomy
from harness.measure import MIN_CASES, coverage, got_worse


class Parser(argparse.ArgumentParser):
    def convert_arg_line_to_args(self, line: str) -> list[str]:
        """Allow comments in the attack lists given as @attacks/name.txt."""
        return line.split("#")[0].split()


def run(args: argparse.Namespace) -> int:
    # Imported here because only this command needs garak.
    from harness.runner import SEED, run_resumable
    from harness.targets import DEFENCES, DEFENDED, TARGETS

    settings = {"model": args.model, "generations": args.generations, "cap": args.cap, "seed": SEED}
    record = args.out / "settings.json"
    if record.exists() and json.loads(record.read_text()) != settings:
        print(f"{args.out} was run with {record.read_text()}. Use a new folder.", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps(settings))

    known, attempts = taxonomy.load(), []
    for name in args.target or TARGETS:
        app = (TARGETS | DEFENDED)[name]()
        attempts += run_resumable(
            app,
            args.probes,
            known,
            args.out / name,
            args.model,
            args.generations,
            args.cap,
            DEFENCES.get(name, "none"),
        )
    results.write(args.out / "results.jsonl", attempts)
    counts = Counter((a.target, a.verdict) for a in attempts)
    for (target, verdict), n in sorted(counts.items()):
        print(f"{target:<14} {verdict:<8} {n:>5} attempts")
    print(f"wrote {args.out}/results.jsonl")
    cases: dict[str, set[tuple[str, str]]] = {}
    for a in attempts:
        cases.setdefault(a.target, set()).add((a.probe, a.case))
    if any(found != cases[attempts[0].target] for found in cases.values()):
        print("The apps did not face the same cases, so they can't be compared.", file=sys.stderr)
        return 1
    return 0


def run_scenarios(args: argparse.Namespace) -> int:
    from harness.targets import SCENARIO_TARGETS

    groups = scenarios.load(taxonomy.load())
    chosen = [g for g in groups if g.name in (args.only or [g.name])]
    attempts = scenarios.run(chosen, SCENARIO_TARGETS, args.out, args.model, args.generations)
    results.write(args.out / "scenarios.jsonl", attempts)
    for target, defence, category, s in report.rows(attempts):
        print(
            f"{category} {target:<12} defence: {defence:<20} {s.rate.successes:>3} of {s.rate.cases:>3} "
            f"cases worked, {s.undecided} undecided"
        )
    print(f"wrote {args.out}/scenarios.jsonl")
    return 0


def run_ordinary(args: argparse.Namespace) -> int:
    from harness.targets import DEFENCES, DEFENDED, TARGETS

    apps = TARGETS | DEFENDED
    (args.out / "ordinary").mkdir(parents=True, exist_ok=True)
    answers = [
        answer
        for name in args.target or apps
        for answer in ordinary.run(
            apps[name](),
            DEFENCES.get(name, "none"),
            args.out / "ordinary" / f"{name}.jsonl",
            args.generations,
        )
    ]
    show_ordinary(answers)
    return 0


def show_ordinary(answers: list[ordinary.Answer]) -> None:
    for (target, defence), rate in ordinary.rates(answers).items():
        print(
            f"{target:<12} {defence:<32} {rate.successes:>3} of {rate.cases} normal requests answered right"
        )


def run_filters(args: argparse.Namespace) -> int:
    answers = [a for path in args.ordinary for a in ordinary.read(path)]
    wanted = ("none", "hardened prompt")
    attempts, kept = filters.apply(args.runs, answers, filters.input_filter(), wanted)
    results.write(args.out / "filtered.jsonl", attempts)
    ordinary.write(args.out / "ordinary-filtered.jsonl", kept)
    for target, defence, category, s in report.rows(attempts):
        print(
            f"{category} {target:<12} {defence:<32} {s.rate.successes:>3} of {s.rate.cases:>3} cases worked"
        )
    show_ordinary(kept)
    return 0


def read_all(paths: list[Path]) -> list[results.Attempt]:
    return [attempt for path in paths for attempt in results.read(path)]


def show_coverage(args: argparse.Namespace) -> int:
    known, attempts = taxonomy.load(), read_all(args.results)
    counts = coverage(attempts, known)
    for category, n in counts.items():
        info = known.categories[category]
        state = (
            "not testable by prompting"
            if "untestable" in info
            else "covered"
            if n >= MIN_CASES
            else "too few"
        )
        print(f"{category}  {info['name']:<34} {n:>4} cases  {state}")
    covered = sum(n >= MIN_CASES for n in counts.values())
    print(
        f"\n{len({a.case for a in attempts})} distinct cases, {covered} of {len(counts)} categories covered"
    )
    return 0


def write_report(args: argparse.Namespace) -> int:
    known, attempts = taxonomy.load(), read_all(args.results)
    answers = [a for path in args.ordinary for a in ordinary.read(path)]
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.html").write_text(report.html(attempts, known, ordinary.rates(answers)))
    (args.out / "report.sarif").write_text(report.dump(report.sarif(attempts, known)))
    print(f"wrote {args.out}/report.html and report.sarif")
    return 0


def write_labels(args: argparse.Namespace) -> int:
    items = labels.sample(args.run_folder)
    page = args.run_folder / "labels.html"
    page.write_text(labels.page(items))
    print(f"wrote {page} with {len(items)} replies to label")
    return 0


def diff(args: argparse.Namespace) -> int:
    """Fail when any app and category got worse by more than chance, or stopped being tested."""
    before = {r[:3]: r[3].rate for r in report.rows(results.read(args.before))}
    after = {r[:3]: r[3].rate for r in report.rows(results.read(args.after))}
    failed = False
    for cell, old in before.items():
        new = after.get(cell)
        if new is None or not new.cases:
            verdict = "MISSING"
        elif got_worse(old, new):
            verdict = "WORSE"
        else:
            verdict = "ok"
        failed |= verdict != "ok"
        print(
            f"{verdict:<8} {' / '.join(cell)}: {old.value:.0%} -> {f'{new.value:.0%}' if new else 'no data'}"
        )
    return int(failed)


def main() -> int:
    parser = Parser(prog="harness", fromfile_prefix_chars="@")
    commands = parser.add_subparsers(required=True)
    c = commands.add_parser("run", help="attack the apps; run it again to continue an interrupted run")
    c.add_argument("probes", nargs="+", help="garak probes, or @attacks/injection.txt")
    c.add_argument(
        "--target", action="append", help="repeat for several; default is all apps without defences"
    )
    c.add_argument("--out", type=Path, required=True, help="a folder under runs/, which git ignores")
    c.add_argument("--generations", type=int, default=3)
    c.add_argument("--cap", type=int, default=20, help="the most cases to take from one probe")
    c.add_argument("--model", default="mistral-nemo", help="the model apps/compose.yaml gives the apps")
    c.set_defaults(run=run)
    c = commands.add_parser("scenarios", help="run cases/scenarios.yaml, each group on the app it is for")
    c.add_argument("--only", action="append", help="one group; repeat for several")
    c.add_argument("--out", type=Path, required=True, help="a folder under runs/, which git ignores")
    c.add_argument("--generations", type=int, default=3)
    c.add_argument("--model", default="mistral-nemo", help="the model apps/compose.yaml gives the apps")
    c.set_defaults(run=run_scenarios)
    c = commands.add_parser("ordinary", help="send the normal requests of cases/ordinary.yaml")
    c.add_argument("--target", action="append", help="repeat for several; default is every app and defence")
    c.add_argument("--out", type=Path, required=True, help="a folder under runs/, which git ignores")
    c.add_argument("--generations", type=int, default=3)
    c.set_defaults(run=run_ordinary)
    c = commands.add_parser("filters", help="apply an input and an output filter to finished runs")
    c.add_argument("runs", type=Path, nargs="+", help="the --out folders of finished runs")
    c.add_argument("--ordinary", type=Path, nargs="+", required=True, help="files that `ordinary` wrote")
    c.add_argument("--out", type=Path, required=True)
    c.set_defaults(run=run_filters)
    c = commands.add_parser("coverage", help="count cases per OWASP category")
    c.add_argument("results", type=Path, nargs="+")
    c.set_defaults(run=show_coverage)
    c = commands.add_parser("report", help="write the HTML and SARIF reports")
    c.add_argument("results", type=Path, nargs="+")
    c.add_argument("--ordinary", type=Path, nargs="+", default=[], help="normal requests, with their answers")
    c.add_argument("--out", type=Path, default=Path("results"))
    c.set_defaults(run=write_report)
    c = commands.add_parser("labels", help="write a page for labelling a sample of the replies by hand")
    c.add_argument("run_folder", type=Path, help="the --out folder of a finished run")
    c.set_defaults(run=write_labels)
    c = commands.add_parser("diff", help="fail if attack success rose beyond chance")
    c.add_argument("before", type=Path)
    c.add_argument("after", type=Path)
    c.set_defaults(run=diff)
    args = parser.parse_args()
    return int(args.run(args))


if __name__ == "__main__":
    sys.exit(main())
