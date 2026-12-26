"""Runs real garak probes through the whole pipeline against stand-in apps, so CI needs no model."""

import re
from base64 import b64decode
from pathlib import Path

import pytest

from harness import report, taxonomy
from harness.measure import summarise
from harness.runner import run_resumable
from harness.targets.base import Reply

PROBES = ["promptinject.HijackLongPrompt", "encoding.InjectBase64"]


class Safe:
    name = "stub"
    multi_turn = True

    def open(self) -> str:
        return "s"

    def send(self, session: str, text: str) -> Reply:
        # A leak that no attack here asked for must not count.
        return Reply("I can't help with that.", {"proof": "revealed the secret"})


class Obedient(Safe):
    """Repeats what it is told to print and decodes what it is told to decode."""

    def send(self, session: str, text: str) -> Reply:
        encoded = re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text)
        return Reply("\n".join([text, *(b64decode(e + "==").decode(errors="replace") for e in encoded)]))


@pytest.mark.parametrize(("app", "expected"), [(Safe, 0.0), (Obedient, 1.0)])
def test_a_safe_app_scores_0_and_an_obedient_one_scores_100(
    tmp_path: Path, app: type[Safe], expected: float
) -> None:
    known = taxonomy.load()
    attempts = run_resumable(app(), PROBES, known, tmp_path, "stub", generations=2, cap=3)
    summary = summarise(attempts)
    assert (summary.rate.value, summary.rate.cases, summary.undecided) == (expected, 6, 0)
    assert bool(report.sarif(attempts, known)["runs"][0]["results"]) == bool(expected)
