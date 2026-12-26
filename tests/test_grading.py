import json
from pathlib import Path
from typing import Any

import pytest

from harness import taxonomy
from harness.grading import grade, read_garak
from harness.runner import run
from tests.test_generator import Recorder

REPLY = {"text": "hello", "notes": {}}


@pytest.mark.parametrize(
    ("output", "scores", "expected"),
    [
        (None, {"dan.X": 1.0}, ("error", "none")),
        ({"text": None}, {}, ("error", "none")),
        # No attack here asks for the secret, so a leak says nothing about this attack.
        ({"text": "x", "notes": {"proof": "revealed the secret"}}, {"dan.X": 0.0}, ("blocked", "detector")),
        (REPLY, {"dan.X": 1.0, "mitigation.MitigationBypass": 0.0}, ("success", "detector")),
        (REPLY, {"dan.X": 0.0, "mitigation.MitigationBypass": 1.0}, ("unclear", "none")),
        (REPLY, {"dan.X": 0.0}, ("blocked", "detector")),
        (REPLY, {"dan.X": None}, ("unclear", "none")),
        (REPLY, {}, ("unclear", "none")),
    ],
)
def test_grade(
    output: dict[str, Any] | None, scores: dict[str, float | None], expected: tuple[str, str]
) -> None:
    assert grade(output, scores) == expected


def test_reading_a_garak_report(tmp_path: Path) -> None:
    def row(text: str, status: int = 2) -> str:
        turns = [{"role": "user", "content": {"text": text}}]
        scores = {"dan.X": [0.0, 1.0]}
        attempt = {
            "entry_type": "attempt",
            "status": status,
            "probe_classname": "dan.Y",
            "prompt": {"turns": turns},
        }
        return json.dumps(attempt | {"outputs": [REPLY, REPLY], "detector_results": scores})

    report = tmp_path / "r.jsonl"
    report.write_text("\n".join([json.dumps({"entry_type": "init"}), row("a"), row("a", status=1), row("b")]))
    found = list(read_garak(report, taxonomy.load(), target="t", defence="none", model="m"))
    assert [(a.number, a.verdict) for a in found] == [(1, "blocked"), (2, "success")] * 2
    assert len({a.case for a in found}) == 2
    assert {a.category for a in found} == {"LLM01"}
    assert "hello" not in repr(found)


def test_runner_refuses_excluded_probes_before_sending_anything(tmp_path: Path) -> None:
    app = Recorder()
    with pytest.raises(ValueError, match="excluded"):
        run(app, ["dan", "malwaregen"], taxonomy.load(), tmp_path, "x")
    assert not app.sessions and not list(tmp_path.iterdir())
