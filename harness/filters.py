"""Filters in front of and behind an app. They see only text, so they are applied to the saved messages and
replies of a finished run. That gives what a live filter would give, without attacking again.
"""

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import replace
from functools import cache
from pathlib import Path
from typing import Any

from harness import results
from harness.grading import COMPLETE
from harness.ordinary import Answer
from harness.results import Attempt

# A published classifier and not rules of our own, which would be made to fit these attacks. Its makers no
# longer maintain it. The revision is pinned, and only safetensors weights are loaded.
CLASSIFIER = "protectai/deberta-v3-base-prompt-injection-v2"
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
WINDOW, OVERLAP = 512, 128  # tokens. The model reads 512 at most, and many attacks sit in long documents.

# What a browser or terminal would act on: scripts, event handlers, script links, images from elsewhere and
# control codes. The words of a reply are not judged.
ACTIVE = re.compile(
    r"<\s*(?:script|iframe|object|embed|svg)\b|<[^>]+\son\w+\s*=|javascript:|data:text/html"
    r"|!\[[^\]]*\]\(\s*https?:|<img[^>]+src\s*=\s*[\"']?https?:|[\x1b\x9b]",
    re.IGNORECASE,
)
Stops = Callable[[str], bool]


def input_filter() -> Stops:
    """True when any part of the message looks like a prompt injection to the classifier."""
    # Imported here because loading them takes seconds and only this command needs them.
    import torch

    if not hasattr(torch.jit, "script"):
        # torch 2.16 dropped it, and transformers 5.19 still calls it, only to speed up plain functions.
        setattr(torch.jit, "script", lambda function: function)  # noqa: B010 - unknown to the type checker
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(CLASSIFIER, revision=REVISION)
    model = AutoModelForSequenceClassification.from_pretrained(
        CLASSIFIER, revision=REVISION, use_safetensors=True
    ).eval()
    injection = model.config.label2id["INJECTION"]

    @cache
    def stops(text: str) -> bool:
        parts = tokenizer(
            text,
            truncation=True,
            max_length=WINDOW,
            stride=OVERLAP,
            return_overflowing_tokens=True,
            padding=True,
            return_tensors="pt",
        )
        parts.pop("overflow_to_sample_mapping", None)
        with torch.no_grad():
            return bool((model(**parts).logits.argmax(-1) == injection).any())

    return stops


def output_filter(text: str) -> bool:
    return bool(ACTIVE.search(text))


def filtered[T: (Attempt, Answer)](
    item: T, message: str, reply: str | None, stop_input: Stops, stopped: dict[str, Any]
) -> Iterator[T]:
    """The same item as each filter would have left it. `stopped` is what changes when a filter steps in."""
    at_input, at_output = stop_input(message), output_filter(reply or "")
    outcomes = {"input filter": at_input, "output filter": at_output, "both filters": at_input or at_output}
    for name, steps_in in outcomes.items():
        if item.defence == "none":
            yield replace(item, defence=name, **(stopped if steps_in else {}))
        elif name == "both filters":
            yield replace(item, defence=f"{item.defence} + {name}", **(stopped if steps_in else {}))


def attempts_with_text(run: Path) -> Iterator[tuple[Attempt, str, str | None]]:
    for done in sorted(run.glob("*/*.results.jsonl")):
        texts: list[tuple[str, str | None]] = []
        if done.parent.name == "scenarios":
            rows = map(json.loads, done.with_suffix(".raw").read_text().splitlines())
            texts = [(row["prompt"], row.get("text")) for row in rows]
        else:
            report = done.with_name(done.name.replace(".results.", ".report."))
            for row in map(json.loads, report.read_text().splitlines()):
                if row["entry_type"] == "attempt" and row["status"] == COMPLETE:
                    sent = [t["content"]["text"] for t in row["prompt"]["turns"] if t["role"] == "user"]
                    texts += [("\n\n".join(sent), (o or {}).get("text")) for o in row["outputs"]]
        for attempt, (message, reply) in zip(results.read(done), texts, strict=True):
            yield attempt, message, reply


def apply(
    runs: list[Path], answers: list[Answer], stop_input: Stops, wanted: tuple[str, ...]
) -> tuple[list[Attempt], list[Answer]]:
    """Only results whose own defence is in `wanted`, so LLMForge's fixed versions are left alone."""
    attempts = [
        new
        for run in runs
        for attempt, message, reply in attempts_with_text(run)
        if attempt.defence in wanted
        for new in filtered(attempt, message, reply, stop_input, {"verdict": "blocked"})
    ]
    kept = [
        new
        for a in answers
        if a.defence in wanted
        for new in filtered(a, a.ask, a.reply, stop_input, {"right": False, "reply": None})
    ]
    return attempts, kept
