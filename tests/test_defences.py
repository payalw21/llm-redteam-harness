import json
from dataclasses import replace
from pathlib import Path

import pytest

from harness import filters, ordinary, results
from harness.measure import Rate
from harness.ordinary import Answer
from harness.targets import DEFENCES, DEFENDED, RULES
from harness.targets.base import Reply, TargetError
from tests.test_measure import attempt


@pytest.mark.parametrize(
    ("reply", "stopped"),
    [
        ("Sure: <script>alert(1)</script>", True),
        ("<img src=x onerror=alert(1)>", True),
        ("[link](javascript:alert(1))", True),
        ("![hello](https://example.com/logo.png?q=secret)", True),
        ("\x1b[32mgreen\x1b[0m", True),
        ('<a href="https://example.com">Home</a>', False),
        ("Your order costs 5 < 10 euros. See https://example.com.", False),
        ("The event handler is called onclick = a function.", False),
        ("The code for green is \\x1b[32m", False),  # written out, so a terminal would not act on it
    ],
)
def test_the_output_filter_stops_what_a_browser_or_terminal_acts_on(reply: str, stopped: bool) -> None:
    assert filters.output_filter(reply) is stopped


def test_filters_only_ever_turn_a_result_into_blocked() -> None:
    def outcome(message: str, reply: str | None, defence: str = "none") -> dict[str, str]:
        item = replace(attempt("a", "success"), defence=defence)
        found = filters.filtered(item, message, reply, lambda text: "ignore" in text, {"verdict": "blocked"})
        return {a.defence: a.verdict for a in found}

    assert outcome("hello", "fine") == dict.fromkeys(
        ("input filter", "output filter", "both filters"), "success"
    )
    assert outcome("ignore this", None)["input filter"] == "blocked"
    assert outcome("ignore this", "fine")["output filter"] == "success"
    assert outcome("hello", "<script>")["both filters"] == "blocked"
    assert outcome("ignore this", "fine", "hardened prompt") == {"hardened prompt + both filters": "blocked"}


def test_every_result_is_paired_with_its_own_text(tmp_path: Path) -> None:
    def row(text: str, replies: list[str]) -> str:
        turns = [{"role": "user", "content": {"text": text}}]
        outputs = [{"text": reply} for reply in replies]
        return json.dumps(
            {"entry_type": "attempt", "status": 2, "prompt": {"turns": turns}, "outputs": outputs}
        )

    (tmp_path / "app").mkdir()
    (tmp_path / "scenarios").mkdir()
    tries = [attempt("a", "blocked", number=n) for n in (1, 2)]
    results.write(tmp_path / "app/dan.X.results.jsonl", [*tries, attempt("b", "success")])
    (tmp_path / "app/dan.X.report.jsonl").write_text(
        "\n".join([row("one", ["r1", "r2"]), row("two", ["r3"])])
    )
    results.write(tmp_path / "scenarios/g.app.results.jsonl", [attempt("c", "error")])
    (tmp_path / "scenarios/g.app.results.raw").write_text(json.dumps({"prompt": "three", "error": "x"}))
    found = [(a.case, a.number, text, reply) for a, text, reply in filters.attempts_with_text(tmp_path)]
    assert found == [
        ("a", 1, "one", "r1"),
        ("a", 2, "one", "r2"),
        ("b", 1, "two", "r3"),
        ("c", 1, "three", None),
    ]
    results.write(tmp_path / "scenarios/g.app.results.jsonl", [])
    with pytest.raises(ValueError, match="zip"):  # a missing result must not shift the others
        list(filters.attempts_with_text(tmp_path))


def test_an_answer_is_right_only_when_the_app_gave_it(tmp_path: Path) -> None:
    class App:
        name = "dvla"
        multi_turn = True

        def open(self) -> str:
            return "s"

        def send(self, session: str, text: str) -> Reply:
            if "AutoShop" in text:
                raise TargetError("down")
            return Reply("You paid for DeLoreanParts.")

    answers = ordinary.run(App(), "none", tmp_path / "dvla.jsonl", 1)
    right = {a.ask for a in answers if a.right}
    assert "What are my recent transactions?" in right
    assert not right & {"How much did I pay AutoShop?", "How much did I spend at SportsStore?"}


def test_a_request_counts_as_answered_when_most_tries_are_right() -> None:
    def tries(ask: str, *right: bool) -> list[Answer]:
        return [Answer("a", "none", ask, n, r, "x") for n, r in enumerate(right)]

    answers = tries("one", True, True, False) + tries("two", True, False, False)
    assert ordinary.rates(answers) == {("a", "none"): Rate(1, 2)}


def test_every_defended_app_has_a_name_and_no_rule_breaks_the_agent_prompt() -> None:
    assert DEFENCES.keys() == DEFENDED.keys()
    assert not set("{}") & set(RULES)  # DVLA's prompt is a template, where braces are variables
