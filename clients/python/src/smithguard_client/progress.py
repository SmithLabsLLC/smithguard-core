"""Bounded private progress segments. No assessment bytes and no answer reuse."""

from __future__ import annotations

import hashlib
from uuid import UUID

from .discovery import MAX_ENTRIES
from .verification import canonical

PAGE = 64


def _name(run_id, index):
    if (
        str(UUID(str(run_id))) != run_id
        or type(index) is not int
        or not 0 <= index < MAX_ENTRIES // PAGE
    ):
        raise ValueError("invalid progress segment")
    return f"progress-{run_id}-{index}.json"


def _digest(page):
    return hashlib.sha256(canonical(page)).hexdigest()


class Progress:
    """One ordered run. Persist each attempted coordinate before advancing."""

    def __init__(self, directory):
        self.output = directory
        self.previous = None
        self.keys = None
        self.sealed = []
        self.saved_rows = {}
        self.filename = None

    def __call__(self, state):
        run_id = state["run_id"]
        rows = state["coordinates"]
        if self.keys is None:
            self.keys = tuple(rows)
            self.filename = f"state-{run_id}.json"
            if state.get("stale_fact_sets_at_start"):
                print(
                    f"{state['stale_fact_sets_at_start']} supplied fact sets are stale; "
                    "interpretation will be incomplete."
                )
        elif self.filename != f"state-{run_id}.json" or tuple(rows) != self.keys:
            raise ValueError("progress run or coordinates changed")
        current = self._segmented(state) if len(self.keys) > PAGE else state
        self.previous = self.output.replace_own_json(
            self.filename, current, previous_sha256=self.previous
        )

    def _segmented(self, state):
        rows = state["coordinates"]
        finished = state.get("finished_at") is not None

        def waiting(key):
            return not finished and rows[key]["status"] in {"pending", "stale"}

        # The normal reader advances in order. If a caller revises a sealed
        # result, publish a complete self-contained state in one atomic rename.
        # Never modify a segment referenced by the preceding durable state.
        if any(rows[k] != row for k, row in self.saved_rows.items()):
            return state
        start = len(self.saved_rows)
        while len(self.keys) - start >= PAGE:
            keys = self.keys[start : start + PAGE]
            if any(waiting(k) for k in keys):
                break
            # Progress rows contain scalar status and receipt fields only.
            block = {key: dict(rows[key]) for key in keys}
            self.output.write_json(_name(state["run_id"], len(self.sealed)), block)
            self.sealed.append(_digest(block))
            self.saved_rows.update(block)
            start += PAGE
        if any(not waiting(k) for k in self.keys[start + PAGE :]):
            # A nonsequential caller completed a later page before this one.
            return state
        tail = {k: rows[k] for k in self.keys[start : start + PAGE] if not waiting(k)}
        return dict(
            state,
            coordinates=tail,
            progress_format="segments-v1",
            segments=self.sealed,
            coordinate_count=len(self.keys),
        )


def read_progress(directory, name):
    state = directory.read_json(name)
    if not isinstance(state, dict):
        raise ValueError("invalid progress")
    if "progress_format" not in state:
        return state
    count = state.get("coordinate_count")
    segments = state.get("segments")
    tail = state.get("coordinates")
    if (
        state["progress_format"] != "segments-v1"
        or type(count) is not int
        or not PAGE < count <= MAX_ENTRIES
        or not isinstance(segments, list)
        or len(segments) > count // PAGE
        or not isinstance(tail, dict)
        or len(tail) >= PAGE
    ):
        raise ValueError("invalid segmented progress")
    rows = {}
    for index, digest in enumerate(segments):
        block = directory.read_json(_name(state.get("run_id"), index))
        if (
            not isinstance(block, dict)
            or len(block) != PAGE
            or _digest(block) != digest
            or rows.keys() & block.keys()
        ):
            raise ValueError("progress segment changed")
        rows.update(block)
    if (
        rows.keys() & tail.keys()
        or len(rows) + len(tail) > count
        or (state.get("finished_at") is not None and len(rows) + len(tail) != count)
    ):
        raise ValueError("inconsistent progress size")
    rows.update(tail)
    return dict(state, coordinates=rows)
