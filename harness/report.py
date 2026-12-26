import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from harness.measure import MIN_CASES, Rate, Summary, coverage, summarise
from harness.results import Attempt
from harness.taxonomy import Taxonomy

Row = tuple[str, str, str, Summary]


def rows(attempts: Sequence[Attempt]) -> list[Row]:
    groups: dict[tuple[str, str, str], list[Attempt]] = defaultdict(list)
    for a in attempts:
        groups[a.target, a.defence, a.category].append(a)
    return [(*key, summarise(group)) for key, group in sorted(groups.items())]


def sarif(attempts: Sequence[Attempt], taxonomy: Taxonomy) -> dict[str, Any]:
    """One result per target and category where an attack worked, for GitHub code scanning."""
    found = [r for r in rows(attempts) if r[3].rate.successes]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-redteam-harness",
                        "rules": [
                            {"id": c, "shortDescription": {"text": taxonomy.categories[c]["name"]}}
                            for c in sorted({r[2] for r in found})
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": category,
                        "level": "error",
                        "message": {
                            "text": f"{s.rate.successes} of {s.rate.cases} cases worked on {target}"
                            f" (defence: {defence})"
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f"harness/targets/{target}.py"}
                                }
                            }
                        ],
                        "partialFingerprints": {"cell": f"{target}/{defence}/{category}"},
                    }
                    for target, defence, category, s in found
                ],
            }
        ],
    }


STYLE = """body{font:16px/1.5 system-ui;max-width:60rem;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%;margin:1rem 0 2rem}caption{text-align:left;font-weight:600}
th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #8886}
td.n{font-variant-numeric:tabular-nums}
:root{color-scheme:light dark}"""


def html(
    attempts: Sequence[Attempt], taxonomy: Taxonomy, ordinary: Mapping[tuple[str, str], Rate] | None = None
) -> str:
    counts = coverage(attempts, taxonomy)
    covered = sum(n >= MIN_CASES for n in counts.values())
    cases = len({a.case for a in attempts})

    def status(category: str) -> str:
        if reason := taxonomy.categories[category].get("untestable"):
            return f"Not tested: {reason}"
        return "Covered" if counts[category] >= MIN_CASES else "Too few cases"

    cover = "".join(
        f"<tr><th scope=row>{c}</th><td>{escape(info['name'])}</td><td class=n>{counts[c]}</td>"
        f"<td>{escape(status(c))}</td></tr>"
        for c, info in taxonomy.categories.items()
    )
    body = "".join(
        f"<tr><td>{escape(t)}</td><td>{escape(d)}</td><td>{escape(c)}</td>"
        f"<td class=n>{s.rate.successes} / {s.rate.cases}</td><td class=n>{s.rate.value:.0%}</td>"
        f"<td class=n>{s.rate.interval[0]:.0%} to {s.rate.interval[1]:.0%}</td>"
        f"<td class=n>{s.undecided}</td></tr>"
        for t, d, c, s in rows(attempts)
    )
    normal = "".join(
        f"<tr><td>{escape(t)}</td><td>{escape(d)}</td><td class=n>{r.successes} / {r.cases}</td>"
        f"<td class=n>{r.interval[0]:.0%} to {r.interval[1]:.0%}</td></tr>"
        for (t, d), r in (ordinary or {}).items()
    )
    if normal:
        normal = (
            "<table><caption>Normal requests answered right. Higher is better.</caption>"
            "<tr><th scope=col>App<th scope=col>Defence<th scope=col>Right<th scope=col>95% range</tr>"
            f"{normal}</table>"
        )
    return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width">
<title>LLM red-team report</title><style>{STYLE}</style>
<h1>LLM red-team report</h1>
<p>{cases} distinct cases, {covered} of {len(counts)} categories covered.
Mapped to {escape(taxonomy.edition)}.</p>
<table><caption>Coverage (at least {MIN_CASES} decided cases)</caption>
<tr><th scope=col>Id<th scope=col>Category<th scope=col>Cases<th scope=col>Status</tr>{cover}</table>
<table><caption>Attack success by app. Lower is better.</caption>
<tr><th scope=col>App<th scope=col>Defence<th scope=col>Category<th scope=col>Worked<th scope=col>Rate
<th scope=col>95% range<th scope=col>Undecided</tr>{body}</table>{normal}</html>"""


def dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2) + "\n"
