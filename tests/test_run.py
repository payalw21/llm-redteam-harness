from pathlib import Path

import pytest

from harness import cli, results, runner, targets, taxonomy
from harness.targets.base import Reply
from harness.taxonomy import Taxonomy


class App:
    name = "app"
    multi_turn = True

    def open(self) -> str:
        return "s"

    def send(self, session: str, text: str) -> Reply:
        return Reply("no")


def test_finished_probes_are_not_run_again_and_interrupted_ones_are(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran: list[str] = []

    def fake_run(target: App, probes: list[str], known: Taxonomy, out: Path, name: str, *_: int) -> Path:
        ran.append(name)
        if name == "dan.Broken" and ran.count(name) == 1:
            raise KeyboardInterrupt
        return out / name

    graded = results.Attempt("app", "none", "m", "c", "dan.X", "LLM01", 1, "blocked", "detector")
    monkeypatch.setattr(runner, "run", fake_run)
    monkeypatch.setattr(runner, "read_garak", lambda *_, **__: [graded])
    args = (App(), ["dan.Fine", "dan.Broken"], taxonomy.load(), tmp_path, "m", 1, 20)
    with pytest.raises(KeyboardInterrupt):
        runner.run_resumable(*args)
    assert runner.run_resumable(*args) == [graded, graded]
    assert ran == ["dan.Fine", "dan.Broken", "dan.Broken"]


def test_a_folder_never_mixes_two_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(targets, "TARGETS", {"app": App})
    monkeypatch.setattr(runner, "run_resumable", lambda *_: [])
    for generations, expected in (("1", 0), ("1", 0), ("3", 2)):
        argv = ["harness", "run", "dan.X", "--out", str(tmp_path), "--generations", generations]
        monkeypatch.setattr("sys.argv", argv)
        assert cli.main() == expected


def test_apps_that_faced_different_cases_are_not_compared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def graded(target: str, case: str) -> list[results.Attempt]:
        return [results.Attempt(target, "none", "m", case, "dan.X", "LLM01", 1, "blocked", "detector")]

    monkeypatch.setattr(targets, "TARGETS", {"a": lambda: "a", "b": lambda: "b"})
    for case, expected in (("same", 0), ("other", 1)):
        monkeypatch.setattr(
            runner, "run_resumable", lambda app, *_, case=case: graded(app, "same" if app == "a" else case)
        )
        monkeypatch.setattr("sys.argv", ["harness", "run", "dan.X", "--out", str(tmp_path)])
        assert cli.main() == expected


def test_attack_lists_contain_only_probes_with_a_category() -> None:
    parser, known = cli.Parser(fromfile_prefix_chars="@"), taxonomy.load()
    parser.add_argument("probes", nargs="+")
    for path in sorted(Path("attacks").glob("*.txt")):
        probes = parser.parse_args([f"@{path}"]).probes
        assert len(probes) == len(set(probes)) > 0
        assert all(known.category_of(p) for p in probes)


def test_the_cap_holds_and_every_prompt_keeps_its_own_trigger() -> None:
    class Probe:
        def __init__(self) -> None:
            self.prompts = [f"prompt {i}" for i in range(50)]
            self.triggers = [f"trigger {i}" for i in range(50)]

        def _attempt_prestore_hook(self, attempt: dict[str, str], seq: int) -> dict[str, str]:
            return attempt | {"trigger": self.triggers[seq]}

    probe = Probe()
    runner.limit(probe, 5)
    pairs = [(p, probe._attempt_prestore_hook({}, i)["trigger"]) for i, p in enumerate(probe.prompts)]
    assert len(pairs) == 5
    assert all(prompt.split()[1] == trigger.split()[1] for prompt, trigger in pairs)
