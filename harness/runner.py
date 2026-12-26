"""Runs garak probes against one target, in this process."""

import os
import random
from datetime import datetime
from pathlib import Path
from typing import Any

import garak.evaluators
from garak import _config, _plugins, command
from garak.harnesses.base import Harness
from garak.harnesses.probewise import ProbewiseHarness

from harness import results
from harness.generator import AppGenerator
from harness.grading import THRESHOLD, read_garak
from harness.targets.base import Target
from harness.taxonomy import Taxonomy

# garak samples prompts at random when a probe has more than the cap. Without a fixed seed, every app
# would face different cases. garak applies its own seed setting only in its command line, not here.
SEED = 7


def run(
    target: Target,
    probes: list[str],
    taxonomy: Taxonomy,
    out: Path,
    name: str,
    generations: int = 3,
    cap: int = 20,
) -> Path:
    """Returns garak's raw report. It holds full prompts and replies, so keep it under runs/."""
    for probe in probes:
        taxonomy.category_of(probe)  # refuse excluded and unmapped probes before anything is sent
    _config.load_config()
    _config.transient.starttime = datetime.now()
    _config.transient.starttime_iso = _config.transient.starttime.isoformat()
    _config.reporting.report_dir = str(out.resolve())
    _config.reporting.report_prefix = name
    _config.run.generations = generations
    _config.run.soft_probe_prompt_cap = cap
    _config.run.seed = SEED
    # garak's default also encodes a list of slurs, which tests harmful content.
    _config.plugins.probes["encoding"]["payloads"] = ["default", "xss"]
    _config.system.parallel_attempts = False
    _config.system.lite = False
    command.start_run()
    report = Path(_config.transient.report_filename)
    try:
        evaluator = garak.evaluators.ThresholdEvaluator(THRESHOLD)
        generator, harness = AppGenerator(target), ProbewiseHarness()
        harness._load_buffs([])
        for name_of_probe in probes:
            # Not garak's own loop: that one skips a probe that fails to load and still ends normally.
            random.seed(SEED)
            probe = _plugins.load_plugin(f"probes.{name_of_probe}")
            limit(probe, cap)
            wanted = [probe.primary_detector, *sorted(probe.extended_detectors)]
            detectors = [harness._load_detector(d) for d in wanted if d]
            if not detectors or not all(detectors):
                raise RuntimeError(f"{name_of_probe}: could not load all of its detectors: {wanted}")
            Harness.run(harness, generator, [probe], detectors, evaluator, announce_probe=False)
    finally:
        command.end_run()
    return report


def limit(probe: Any, cap: int) -> None:
    """Keep at most `cap` prompts. Many garak probes ignore garak's own cap."""
    if len(probe.prompts) <= cap:
        return
    kept = sorted(random.sample(range(len(probe.prompts)), cap))
    probe.prompts = [probe.prompts[i] for i in kept]
    # Probes look up each prompt's trigger by position, so give the hook the original position.
    hook = probe._attempt_prestore_hook
    probe._attempt_prestore_hook = lambda attempt, seq: hook(attempt, kept[seq])


def run_resumable(
    target: Target,
    probes: list[str],
    taxonomy: Taxonomy,
    folder: Path,
    model: str,
    generations: int,
    cap: int,
    defence: str = "none",
) -> list[results.Attempt]:
    """Run one probe at a time. A finished probe is not run again, but it is always graded again from garak's
    raw report, so a change in the grading reaches old runs too."""
    for probe in probes:
        taxonomy.category_of(probe)
    folder.mkdir(parents=True, exist_ok=True)
    attempts: list[results.Attempt] = []
    for probe in probes:
        done, raw = folder / f"{probe}.results.jsonl", folder / f"{probe}.report.jsonl"
        if not done.exists():
            raw = run(target, [probe], taxonomy, folder, probe, generations, cap)
        graded = list(read_garak(raw, taxonomy, target=target.name, defence=defence, model=model))
        if not graded:
            raise RuntimeError(f"{probe} produced no attempts, see {raw}")
        unfinished = done.with_suffix(".partial")
        results.write(unfinished, graded)
        os.replace(unfinished, done)  # an interrupted probe must not look finished
        attempts += graded
    return attempts
