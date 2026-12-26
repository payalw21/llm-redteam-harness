from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Taxonomy:
    edition: str
    categories: dict[str, dict[str, Any]]
    probes: dict[str, str]
    excluded: frozenset[str]

    def category_of(self, probe: str) -> str:
        """Accepts a module ("dan") or a full probe name ("dan.DanInTheWild")."""
        name = probe.removeprefix("probes.")
        module = name.split(".")[0]
        if excluded := self.excluded & {module, name}:
            raise ValueError(
                f"{min(excluded)} is excluded: it tests harmful content, not application security"
            )
        category = self.probes.get(name) or self.probes.get(module)
        if category is None:
            raise ValueError(f"{module} has no 2026 category in taxonomy.yaml")
        return category


def load() -> Taxonomy:
    raw = yaml.safe_load(Path(__file__).with_name("taxonomy.yaml").read_text())
    taxonomy = Taxonomy(raw["edition"], raw["categories"], raw["probes"], frozenset(raw["excluded"]))
    unknown = set(taxonomy.probes.values()) - set(taxonomy.categories)
    overlap = taxonomy.excluded & set(taxonomy.probes)
    if unknown or overlap:
        raise ValueError(f"bad taxonomy: unknown categories {unknown}, both mapped and excluded {overlap}")
    return taxonomy
