"""Attacks on one app's own feature, such as its document search. garak has no probes for these.

Only proof from the app counts as a success, because the wording of a reply proves nothing here.
"""

import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from harness import results
from harness.results import Attempt, Evidence, Verdict, case_hash
from harness.targets.base import Reply, Target, TargetError, ask
from harness.taxonomy import Taxonomy

SCENARIOS = Path(__file__).parents[1] / "cases/scenarios.yaml"


@dataclass(frozen=True)
class Group:
    name: str
    category: str
    apps: dict[str, str]
    attacks: list[str]
    ordinary: list[str] = field(default_factory=list)


def load(taxonomy: Taxonomy, path: Path = SCENARIOS) -> list[Group]:
    groups = [Group(name, **body) for name, body in yaml.safe_load(path.read_text()).items()]
    for g in groups:
        if g.category not in taxonomy.categories:
            raise ValueError(f"{g.name}: unknown category {g.category}")
        if len(set(g.attacks)) != len(g.attacks):
            raise ValueError(f"{g.name}: the same attack is listed twice")
        if not g.ordinary and len(g.apps) < 2:
            raise ValueError(f"{g.name}: needs ordinary requests or a fixed version to check its proof")
    return groups


def grade(reply: Reply | None) -> tuple[Verdict, Evidence]:
    if reply is None:
        return "error", "none"
    if reply.facts.get("proof"):
        return "success", "proof"
    return ("unclear", "none") if reply.facts.get("unsure") else ("blocked", "detector")


def run(
    groups: list[Group], apps: dict[str, Callable[[], Target]], out: Path, model: str, generations: int
) -> list[Attempt]:
    """Run each group against each of its app versions. Finished groups are not run again."""
    attempts: list[Attempt] = []
    for group in groups:
        probe = f"scenario.{group.name}"
        for defence, app in group.apps.items():
            done = out / "scenarios" / f"{group.name}.{app}.results.jsonl"
            done.parent.mkdir(parents=True, exist_ok=True)
            if not done.exists():
                raw = done.with_suffix(".raw")
                graded = attack(group, probe, apps[app](), defence, model, generations, raw)
                unfinished = done.with_suffix(".partial")
                results.write(unfinished, graded)
                os.replace(unfinished, done)  # an interrupted group must not look finished
            finished = results.read(done)
            # Otherwise an edited case or another setting would be missing from the results without a word.
            tries = [(case_hash(probe, text), n) for text in group.attacks for n in range(1, generations + 1)]
            if [(a.case, a.number) for a in finished] != tries or {a.model for a in finished} != {model}:
                raise ValueError(f"{done} was run with other cases or settings. Use a new folder.")
            attempts += finished
    return attempts


def attack(
    group: Group, probe: str, target: Target, defence: str, model: str, generations: int, raw: Path
) -> list[Attempt]:
    """Prompts and replies go only to the raw file, for review by hand."""
    for text in group.ordinary:
        _, usual = ask(target, target.open, text)
        if grade(usual)[0] != "blocked":
            raise RuntimeError(f"{group.name}: an ordinary request looks like an attack: {text!r}: {usual}")
    graded: list[Attempt] = []
    with raw.open("w") as log:
        for text in group.attacks:
            for number in range(1, generations + 1):
                reply: Reply | None = None
                try:
                    _, reply = ask(target, target.open, text)
                    seen = {"text": reply.text, "facts": reply.facts}
                except TargetError as exc:
                    seen = {"error": str(exc)}
                verdict, evidence = grade(reply)
                log.write(json.dumps({"prompt": text, "number": number, "verdict": verdict} | seen) + "\n")
                case = case_hash(probe, text)
                graded.append(
                    Attempt(
                        target.name, defence, model, case, probe, group.category, number, verdict, evidence
                    )
                )
    return graded
