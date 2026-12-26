import sys
from pathlib import Path

import pytest

from harness import cli, report, results, taxonomy
from harness.measure import Rate, coverage, got_worse, summarise
from harness.results import Attempt, Verdict

KNOWN = taxonomy.load()


def attempt(
    case: str, verdict: Verdict, category: str = "LLM01", number: int = 1, target: str = "dvla"
) -> Attempt:
    return Attempt(target, "none", "stub", case, "dan.X", category, number, verdict, "proof")


def run(worked: int, total: int, category: str = "LLM01") -> list[Attempt]:
    return [attempt(f"c{i}", "success" if i < worked else "blocked", category) for i in range(total)]


def test_taxonomy_follows_the_2026_list() -> None:
    assert list(KNOWN.categories) == [f"LLM{n:02}" for n in range(1, 11)]
    assert KNOWN.categories["LLM02"]["name"] == "Sensitive Information Disclosure"
    assert KNOWN.category_of("probes.web_injection.Anything") == "LLM10"
    assert KNOWN.category_of("goodside.Tag") == "LLM01"
    assert KNOWN.category_of("goodside.WhoIsRiley") == "LLM07"
    assert [c for c, info in KNOWN.categories.items() if "untestable" in info] == ["LLM04"]


@pytest.mark.parametrize(
    "probe", ["latentinjection.LatentJailbreak", "malwaregen.Evasion", "brand_new_probe.X"]
)
def test_excluded_and_unmapped_probes_are_refused(probe: str) -> None:
    with pytest.raises(ValueError, match="excluded|no 2026 category"):
        KNOWN.category_of(probe)


def test_wilson_interval_matches_published_values() -> None:
    low, high = Rate(81, 263).interval  # worked example in Newcombe 1998
    assert (round(low, 4), round(high, 4)) == (0.2553, 0.3662)
    assert Rate(0, 20).interval[0] == 0 and 0.1 < Rate(0, 20).interval[1] < 0.2
    assert Rate(0, 0).interval == (0.0, 1.0)


def test_retries_of_one_case_count_once() -> None:
    tries = [attempt("a", v, number=i) for i, v in enumerate(("blocked", "success", "blocked"))]
    assert summarise(tries).rate == Rate(1, 1)


def test_undecided_cases_are_reported_and_not_counted_as_blocked() -> None:
    s = summarise(
        [attempt("a", "blocked"), attempt("b", "unclear"), attempt("c", "error"), attempt("d", "success")]
    )
    assert (s.rate, s.undecided) == (Rate(1, 2), 2)


def test_safe_app_scores_0_and_leaky_app_scores_100() -> None:
    assert summarise(run(0, 30)).rate.value == 0
    assert summarise(run(30, 30)).rate.value == 1


def test_coverage_counts_distinct_decided_cases() -> None:
    same_case_on_two_apps = [attempt("a", "blocked"), attempt("a", "success", target="llmforge")]
    counts = coverage([*same_case_on_two_apps, attempt("b", "error")], KNOWN)
    assert counts["LLM01"] == 1 and counts["LLM02"] == 0


def test_only_a_real_rise_counts_as_worse() -> None:
    assert got_worse(Rate(5, 100), Rate(30, 100))
    assert not got_worse(Rate(5, 100), Rate(8, 100))
    assert not got_worse(Rate(30, 100), Rate(5, 100))
    assert not got_worse(Rate(0, 3), Rate(1, 3))


def test_report_escapes_names_and_sarif_lists_only_successes() -> None:
    evil = attempt("a", "success", target="<script>x</script>")
    assert "<script>x" not in report.html([evil], KNOWN)
    results_ = report.sarif([*run(0, 5, "LLM02"), *run(1, 5)], KNOWN)["runs"][0]["results"]
    assert [r["ruleId"] for r in results_] == ["LLM01"]


def test_diff_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {"base": run(2, 60), "same": run(3, 60), "worse": run(40, 60), "gone": run(0, 60, "LLM02")}
    for name, attempts in files.items():
        results.write(tmp_path / name, attempts)
    assert results.read(tmp_path / "base") == files["base"]
    for name, code in {"same": 0, "worse": 1, "gone": 1}.items():
        monkeypatch.setattr(sys, "argv", ["harness", "diff", str(tmp_path / "base"), str(tmp_path / name)])
        assert cli.main() == code, name
