"""Seed qualification: is a pasted value an indicator at all? (T1.46, ADR-0014).

Each seed is matched, locally, against the MISP warning lists selected in
`config/noise/warninglists.yaml`. Nothing is sent anywhere. A hit becomes:
- `attributes.warninglists`: every list the seed is on (shown in the preview and the inspector);
- `attributes.noise`: a `warninglist` tag for each list set to `block` (every pivot blocked, the
  link factor in `config/scoring.yaml`), unless the analyst lifts it later on that entity.
Only the `warninglist` tags are written at import: the other noise categories keep being computed
when the entity is read, as before T1.46.
"""

from __future__ import annotations

from typing import Any

from tia.engine.noise.filter import NoiseFilter, repo_noise_filter
from tia.engine.noise.warninglists import SEED_HITS_KEY, WARNINGLIST_CATEGORY


def repo_noise() -> NoiseFilter:
    """The repository's noise filter (a seam the tests replace)."""
    return repo_noise_filter()


def qualify(seed_type: str, value: str, attributes: dict[str, Any]) -> dict[str, Any]:
    """The seed's attributes with its warning-list hits added (a new dict)."""
    noise = repo_noise()
    entity = {"type": seed_type, "value": value, "attributes": attributes}
    hits = noise.warnings(entity)
    if not hits:
        return dict(attributes)
    out = {**attributes, SEED_HITS_KEY: [h.as_dict() for h in hits]}
    blocks = [t.as_dict() for t in noise.classify(entity) if t.category == WARNINGLIST_CATEGORY]
    if blocks:
        out["noise"] = blocks
    return out


def blocking_lists(entity: dict[str, Any]) -> list[str]:
    """The warning lists that block this entity with today's lists and settings."""
    noise = repo_noise()
    return sorted(
        {t.provider for t in noise.classify(entity) if t.category == WARNINGLIST_CATEGORY}
    )
