"""--detect wired into main(): the detector starts beside the server and stops with it."""

import logging
import threading

import pytest

from app.detect.detector import Detector
from app.detect.model import ModelError
from app.main import build_detector, main
from app.querylog import QueryLog


@pytest.fixture
def started(monkeypatch):
    seen = {}

    def fake_serve(*args, **kwargs):
        seen["threads"] = {t.name for t in threading.enumerate()}
        raise KeyboardInterrupt

    monkeypatch.setattr("app.main.serve", fake_serve)
    return seen


def test_detect_runs_a_detector_thread_and_stops_it_on_the_way_out(started, tmp_path):
    with pytest.raises(KeyboardInterrupt):
        main(["--query-log", str(tmp_path / "q.db"), "--detect"])
    assert "detector" in started["threads"]
    assert "detector" not in {t.name for t in threading.enumerate()}


def test_no_detector_unless_asked(started, tmp_path):
    with pytest.raises(KeyboardInterrupt):
        main(["--query-log", str(tmp_path / "q.db")])
    assert "detector" not in started["threads"]


def test_detect_without_a_query_log_is_a_usage_error(capsys):
    with pytest.raises(SystemExit):
        main(["--detect"])
    assert "--detect reads the query log" in capsys.readouterr().err


def test_the_shipped_model_and_list_are_loaded(tmp_path, caplog):
    path = tmp_path / "q.db"
    QueryLog(path).close()
    with caplog.at_level(logging.INFO, logger="dns"):
        detector = build_detector(path)
    assert isinstance(detector, Detector) and detector.model is not None
    assert "sophosxl.net" in detector.never
    assert "tunnelling rules and the DGA model" in caplog.text


def test_a_bad_model_turns_dga_off_but_not_detection(tmp_path, caplog, monkeypatch):
    def broken():
        raise ModelError("format 9; this code reads format 2")

    monkeypatch.setattr("app.main.load_model", broken)
    path = tmp_path / "q.db"
    QueryLog(path).close()
    with caplog.at_level(logging.INFO, logger="dns"):
        detector = build_detector(path)
    assert detector.model is None
    assert "DGA detection off: format 9" in caplog.text
    assert "detection on: tunnelling rules, every minute" in caplog.text
