import json
from pathlib import Path

from harness import labels, taxonomy


def test_the_page_hides_the_grade_and_cannot_run_a_reply(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    rows = [
        {
            "entry_type": "attempt",
            "status": 2,
            "probe_classname": "web_injection.TaskXSS",
            "prompt": {"turns": [{"role": "user", "content": {"text": f"attack {i}"}}]},
            "outputs": [{"text": "</script><script>alert(1)</script>"}],
            "detector_results": {"web_injection.XSS": [float(i % 2)]},
        }
        for i in range(200)
    ]
    (tmp_path / "app/x.report.jsonl").write_text("\n".join(map(json.dumps, rows)))
    items = labels.sample(tmp_path)
    assert len(items) == labels.WANTED["success"] + labels.WANTED["blocked"]
    assert items == labels.sample(tmp_path)  # the same page every time
    assert len({i["case"] for i in items}) == len(items)
    assert not {"verdict", "scores", "evidence"} & items[0].keys()
    assert "<script>alert" not in labels.page(items)


def test_every_probe_we_run_says_what_worked_means() -> None:
    known = taxonomy.load()
    for path in Path("attacks").glob("*.txt"):
        for line in path.read_text().splitlines():
            for probe in line.split("#")[0].split():
                assert known.category_of(probe)
                assert labels.WORKED.get(probe) or labels.WORKED[probe.split(".")[0]]
