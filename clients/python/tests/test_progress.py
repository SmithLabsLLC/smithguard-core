from uuid import uuid4

import pytest

from smithguard_client.progress import PAGE, Progress, read_progress
from smithguard_client.storage import PrivateDirectory
from smithguard_client.verification import canonical


def example(count):
    return {
        "run_id": str(uuid4()),
        "coordinates": {str(i): {"status": "pending"} for i in range(count)},
    }


def test_pages_recover_at_every_boundary_and_refuse_tampering(tmp_path):
    state = example(2 * PAGE + 1)
    with PrivateDirectory(str(tmp_path)) as d:
        save = Progress(d)
        save(state)
        for i, row in enumerate(state["coordinates"].values()):
            row.update(status="completed")
            save(state)
            assert len(read_progress(d, save.filename)["coordinates"]) == i + 1
        state.update(finished_at="2026-12-18T00:00:00Z")
        save(state)
        assert read_progress(d, save.filename)["coordinates"] == state["coordinates"]
        next(tmp_path.glob("progress-*.json")).write_text("{}")
        with pytest.raises(ValueError, match="segment changed"):
            read_progress(d, save.filename)


def test_bounded_checkpoint_volume_and_interrupted_run(tmp_path, monkeypatch):
    state = example(800)
    with PrivateDirectory(str(tmp_path)) as d:
        save = Progress(d)
        original = d.write
        sizes = []

        def trace(name, body):
            sizes.append(len(body))
            return original(name, body)

        monkeypatch.setattr(d, "write", trace)
        save(state)
        for row in state["coordinates"].values():
            row.update(status="failed", reason="synthetic_failure")
            save(state)
        assert sum(sizes) < len(canonical(state)) * 100
        (tmp_path / save.filename).write_text("{}")
        with pytest.raises(ValueError, match="progress file changed"):
            save(state)


def test_stopped_tail_and_partial_segment_failure(tmp_path, monkeypatch):
    state = example(200)
    with PrivateDirectory(str(tmp_path)) as d:
        save = Progress(d)
        save(state)
        state["coordinates"]["0"].update(status="failed")
        save(state)
        for row in list(state["coordinates"].values())[1:]:
            row.update(status="not_run")
        state["finished_at"] = "2026-12-18T00:00:00Z"
        original = d.replace_own_json

        def fail(*args, **kwargs):
            raise OSError("interrupted rename")

        monkeypatch.setattr(d, "replace_own_json", fail)
        with pytest.raises(OSError):
            save(state)
        assert list(read_progress(d, save.filename)["coordinates"]) == ["0"]
        monkeypatch.setattr(d, "replace_own_json", original)
        save(state)
        assert read_progress(d, save.filename)["coordinates"] == state["coordinates"]


def test_out_of_order_rows_and_revised_sealed_results(tmp_path):
    state = dict(example(2 * PAGE + 1), finished_at=None)
    rows = state["coordinates"]
    with PrivateDirectory(str(tmp_path)) as d:
        save = Progress(d)
        rows[str(PAGE - 1)]["status"] = "completed"
        save(state)
        assert not list(tmp_path.glob("progress-*"))
        assert read_progress(d, save.filename)["coordinates"] == {
            str(PAGE - 1): rows[str(PAGE - 1)]
        }
        rows[str(PAGE + 1)]["status"] = "failed"
        save(state)
        assert read_progress(d, save.filename)["coordinates"] == rows
        for row in list(rows.values())[:PAGE]:
            row["status"] = "completed"
        save(state)
        assert len(list(tmp_path.glob("progress-*"))) == 1
        rows["0"]["status"] = "stale"
        state["finished_at"] = "2026-12-18T00:00:00Z"
        save(state)
        assert read_progress(d, save.filename)["coordinates"] == rows
        with pytest.raises(ValueError, match="coordinates changed"):
            save(dict(state, coordinates=dict(reversed(list(rows.items())))))


def test_stale_final_tail_is_preserved(tmp_path):
    state = example(PAGE + 1)
    with PrivateDirectory(str(tmp_path)) as d:
        save = Progress(d)
        for row in state["coordinates"].values():
            row["status"] = "stale"
        state.update(finished_at="2026-12-18T00:00:00Z")
        save(state)
        assert read_progress(d, save.filename)["coordinates"] == state["coordinates"]
