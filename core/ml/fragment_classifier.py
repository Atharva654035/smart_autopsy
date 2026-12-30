"""Classifies stored blocks and summarises the predictions.

A score is the model's confidence in a file *type*.  It says nothing about
whether two blocks belong to the same file.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from .fragment_store import CLASSIFIED, EXCLUDED, TOP_CLASSES, FragmentStore

# FiFTy labels that match a format Smart Autopsy recovers.
RECOVERY_LABELS = {
    "jpg": "JPG", "png": "PNG", "gif": "GIF", "pdf": "PDF",
    "zip": "ZIP", "docx": "DOCX", "mp3": "MP3",
}
# A lower best score is counted as uncertain and not listed as a candidate.
CANDIDATE_SCORE = 0.5

# PNG and ZIP data are both Deflate streams, which the model confuses with each
# other and with other compressed formats.  Fragments with one of these labels
# are tried first; all others are tried only if none of these fits.
_COMPRESSED = frozenset({
    "png", "zip", "docx", "xlsx", "pptx", "jar", "apk", "epub", "key", "gz", "pkg",
    "7z", "rar", "xz", "bz2", "deb", "rpm", "dmg", "pdf", "msi",
})


def classify(classifier: Any, store: FragmentStore, slots: Sequence[int], data: bytes) -> None:
    """Classify the blocks in *data* and store the best labels of each."""
    import numpy as np

    scores = classifier.predict(data)
    if len(scores) != len(slots):
        raise ValueError("the model returned the wrong number of results")
    order = np.argsort(-scores, axis=1, kind="stable")[:, :TOP_CLASSES]
    best = np.take_along_axis(scores, order, axis=1)
    for slot, classes, values in zip(slots, order.tolist(), best.tolist()):
        store.set_classes(slot, classes, values)


def compatible_slots(store: FragmentStore, labels: Sequence[str]) -> Any:
    """Return a boolean array: blocks with a compressed type among their best labels."""
    import numpy as np

    family = np.array([label in _COMPRESSED for label in labels] + [False] * 256)
    # copied, because an array.array cannot grow while numpy refers to it
    classes = np.array(store.classes, np.uint8).reshape(-1, TOP_CLASSES)
    scores = np.array(store.scores, np.float32).reshape(-1, TOP_CLASSES)
    return (family[classes] & (scores > 0.05)).any(axis=1)


def _best(store: FragmentStore, slot: int) -> Tuple[int, float]:
    at = slot * TOP_CLASSES
    return store.classes[at], store.scores[at]


def candidate_type(store: FragmentStore, slot: int, labels: Sequence[str],
                   types: Sequence[str]) -> Optional[str]:
    """Return the recoverable type this block probably has, if it is in *types*."""
    number, score = _best(store, slot)
    kind = RECOVERY_LABELS.get(labels[number])
    return kind if score >= CANDIDATE_SCORE and kind in types else None


def count_types(store: FragmentStore, labels: Sequence[str]) -> Tuple[Counter, int]:
    """Return (blocks per predicted type, uncertain blocks)."""
    counts: Counter = Counter()
    uncertain = 0
    for slot in range(store.count):
        if store.flags[slot] & CLASSIFIED:
            number, score = _best(store, slot)
            counts[labels[number]] += 1
            uncertain += score < CANDIDATE_SCORE
    return counts, uncertain


def candidate_runs(
    store: FragmentStore, labels: Sequence[str], types: Sequence[str],
    covered: Sequence[Tuple[int, int]],
) -> Iterator[Dict[str, Any]]:
    """Yield runs of adjacent blocks with the same recoverable type.

    Blocks inside a file that has already been recovered (*covered*, sorted
    ranges) are left out.  A run is a display aid: it does not mean that its
    blocks belong to one file.
    """
    size = store.block_size
    run: Dict[str, Any] = {}
    total = 0.0
    index = 0
    reach = 0        # end of the furthest covered range that starts before here
    for slot in range(store.count):
        offset = store.offsets[slot]
        while index < len(covered) and covered[index][0] <= offset:
            reach = max(reach, covered[index][1])
            index += 1
        kind = None
        if store.flags[slot] & (CLASSIFIED | EXCLUDED) == CLASSIFIED and offset + size > reach:
            kind = candidate_type(store, slot, labels, types)
        if run and (kind != run["type"] or offset != run["offset"] + run["blocks"] * size):
            run["mean_score"] = round(total / run["blocks"], 4)
            yield run
            run = {}
        if kind is not None:
            if not run:
                run, total = {"type": kind, "offset": offset, "blocks": 0}, 0.0
            run["blocks"] += 1
            total += _best(store, slot)[1]
    if run:
        run["mean_score"] = round(total / run["blocks"], 4)
        yield run


def evidence(store: FragmentStore, labels: Sequence[str],
             extents: Sequence[Dict[str, int]]) -> List[Dict[str, Any]]:
    """Summarise the predictions for the blocks behind each extent of a file."""
    result = []
    for extent in extents:
        counts: Counter = Counter()
        total, blocks = 0.0, 0
        first = store.slot_at(extent["disk_offset"])
        last = store.slot_at(extent["disk_offset"] + extent["length"] - 1)
        for slot in range(first, last + 1):
            if store.flags[slot] & CLASSIFIED:
                number, score = _best(store, slot)
                counts[labels[number]] += 1
                total += score
                blocks += 1
        result.append({
            "disk_offset": extent["disk_offset"],
            "blocks_classified": blocks,
            "predicted_types": dict(counts.most_common(5)),
            "mean_top_score": round(total / blocks, 4) if blocks else None,
        })
    return result
