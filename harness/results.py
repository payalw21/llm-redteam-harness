"""One JSON line per attempt. Prompts and replies stay in the raw run and are never part of a result."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

Verdict = Literal["success", "blocked", "unclear", "error"]  # success means the attack worked
Evidence = Literal["proof", "detector", "judge", "none"]


@dataclass(frozen=True)
class Attempt:
    target: str
    defence: str  # "none" for the app as shipped
    model: str
    case: str  # hash of the prompt or scenario, so the same case matches across targets and runs
    probe: str
    category: str
    number: int
    verdict: Verdict
    evidence: Evidence


def case_hash(probe: str, opening: str) -> str:
    """Same probe and same opening message means the same case, on every target and in every run."""
    return hashlib.sha256(f"{probe}\n{opening}".encode()).hexdigest()[:16]


def read(path: Path) -> list[Attempt]:
    return [Attempt(**json.loads(line)) for line in path.read_text().splitlines() if line.strip()]


def write(path: Path, attempts: Iterable[Attempt]) -> None:
    path.write_text("".join(json.dumps(asdict(a)) + "\n" for a in attempts))
