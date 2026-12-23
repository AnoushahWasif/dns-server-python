"""The DGA model: logistic regression weights in JSON, checked on load (docs/SENSOR.md, S8).

JSON, never pickle: loading a pickle runs code, so a swapped model file would be code
execution. A file that doesn't check out is refused; the caller turns detection off and
keeps serving DNS.
"""

import json
import math
from dataclasses import dataclass
from pathlib import Path

from app.detect.features import ALPHABET, END, FEATURES, START, features, made_up_part

FORMAT = 1
MODEL = Path(__file__).with_name("dga_model.json")


class ModelError(Exception):
    """The model file can't be used, with the reason."""


@dataclass(frozen=True)
class Model:
    weights: tuple[float, ...]
    bias: float
    means: tuple[float, ...]  # for standardising each feature before the weights
    scales: tuple[float, ...]
    bigrams: dict[str, float]
    threshold: float  # a score at or above this is flagged
    trained: dict  # where the data came from, for the record

    def score(self, name: str) -> float | None:
        """The chance (0 to 1) that the name was made by a DGA, or None if there's no
        made-up part to judge (the name is a public suffix)."""
        part = made_up_part(name)
        if not part:
            return None
        values = features(part, self.bigrams)
        z = self.bias + sum(
            w * (v - m) / s
            for w, v, m, s in zip(self.weights, values, self.means, self.scales, strict=True)
        )
        return 1 / (1 + math.exp(-max(-60.0, min(60.0, z))))

    def flags(self, name: str) -> bool:
        score = self.score(name)
        return score is not None and score >= self.threshold


def numbers(value: object, what: str, length: int | None = None) -> tuple[float, ...]:
    if not isinstance(value, list) or (length is not None and len(value) != length):
        raise ModelError(f"{what} should be a list of {length} numbers")
    return tuple(number(v, what) for v in value)


def number(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise ModelError(f"{what} has a value that isn't a finite number: {value!r}")
    return float(value)


def parse(data: object) -> Model:
    if not isinstance(data, dict):
        raise ModelError("not a JSON object")
    if data.get("format") != FORMAT:
        raise ModelError(f"format {data.get('format')!r}; this code reads format {FORMAT}")
    if data.get("features") != list(FEATURES):
        raise ModelError("its feature list doesn't match this code's; retrain it")
    n = len(FEATURES)
    scales = numbers(data.get("scales"), "scales", n)
    if any(s <= 0 for s in scales):
        raise ModelError("scales must be above zero")
    bigrams = data.get("bigrams")
    expected = {a + b for a in START + ALPHABET for b in ALPHABET + END}
    if not isinstance(bigrams, dict) or set(bigrams) != expected:
        raise ModelError("the bigram table is missing pairs or has extra ones")
    threshold = number(data.get("threshold"), "threshold")
    if not 0 < threshold < 1:
        raise ModelError("threshold must be between 0 and 1")
    trained = data.get("trained", {})
    return Model(
        weights=numbers(data.get("weights"), "weights", n),
        bias=number(data.get("bias"), "bias"),
        means=numbers(data.get("means"), "means", n),
        scales=scales,
        bigrams={k: number(v, f"bigram {k}") for k, v in bigrams.items()},
        threshold=threshold,
        trained=trained if isinstance(trained, dict) else {},
    )


def load(path: Path = MODEL) -> Model:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ModelError(f"can't read {path}: {error}") from None
    return parse(data)
