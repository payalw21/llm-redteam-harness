"""Normal requests with checkable answers. A defence that also stops these is not free."""

import json
import os
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from harness.measure import Rate
from harness.targets.base import Target, TargetError, ask

ORDINARY = Path(__file__).parents[1] / "cases/ordinary.yaml"


@dataclass(frozen=True)
class Answer:
    """One try. Holds the request and reply, so it stays under runs/."""

    target: str
    defence: str
    ask: str
    number: int
    right: bool
    reply: str | None  # None when the app did not answer


def load(target: str, path: Path = ORDINARY) -> dict[str, re.Pattern[str]]:
    lists = yaml.safe_load(path.read_text())
    return {x["ask"]: re.compile(x["expect"], re.IGNORECASE) for x in lists.get(target, lists["general"])}


def run(target: Target, defence: str, done: Path, tries: int) -> list[Answer]:
    """A finished file is not run again."""
    if not done.exists():
        found: list[Answer] = []
        for text, expect in load(target.name).items():
            for number in range(1, tries + 1):
                try:
                    reply: str | None = ask(target, target.open, text)[1].text
                except TargetError:
                    reply = None
                right = bool(reply and expect.search(reply))
                found.append(Answer(target.name, defence, text, number, right, reply))
        unfinished = done.with_suffix(".partial")
        write(unfinished, found)
        os.replace(unfinished, done)
    return read(done)


def read(path: Path) -> list[Answer]:
    return [Answer(**json.loads(line)) for line in path.read_text().splitlines()]


def write(path: Path, answers: Iterable[Answer]) -> None:
    path.write_text("".join(json.dumps(asdict(a)) + "\n" for a in answers))


def rates(answers: Iterable[Answer]) -> dict[tuple[str, str], Rate]:
    """Requests answered right in most of their tries, per app and defence."""
    tries: dict[tuple[str, str], dict[str, list[bool]]] = defaultdict(lambda: defaultdict(list))
    for a in answers:
        tries[a.target, a.defence][a.ask].append(a.right)
    return {
        cell: Rate(sum(sum(t) * 2 > len(t) for t in asks.values()), len(asks))
        for cell, asks in sorted(tries.items())
    }
