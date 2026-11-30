"""Готовность SCM/pipe: только mock, никаких запусков реальной службы."""
from types import SimpleNamespace

import pytest

from service import client, scm


def test_pending_service_waits_until_running(monkeypatch):
    states = iter([{"state": scm.START_PENDING, "exit_code": 0},
                   {"state": scm.RUNNING, "exit_code": 0}])
    monkeypatch.setattr(scm, "query", lambda name: next(states))
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    scm.wait_running("fixture")


def test_stopped_service_is_not_success(monkeypatch):
    monkeypatch.setattr(scm, "query", lambda name: {"state": scm.STOPPED, "exit_code": 5})
    with pytest.raises(OSError, match="5"):
        scm.wait_running("fixture")


def test_pending_timeout_is_not_success(monkeypatch):
    monkeypatch.setattr(scm, "query", lambda name: {"state": scm.START_PENDING, "exit_code": 0})
    with pytest.raises(TimeoutError):
        scm.wait_running("fixture", wait=0)


def test_pipe_retries_and_closes_failed_connection(monkeypatch):
    attempts = []
    closed = []
    def call(*args, **kwargs):
        attempts.append(kwargs)
        if len(attempts) == 1:
            raise client.ServiceError("fixture")
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    value = SimpleNamespace(call=call, close=lambda: closed.append(True))
    assert client._ready_client(value) is value
    assert len(attempts) == 2 and closed == [True]


def test_pipe_timeout_closes_connection(monkeypatch):
    closed = []
    def call(*args, **kwargs):
        raise client.ServiceError("fixture")
    value = SimpleNamespace(call=call, close=lambda: closed.append(True))
    assert client._ready_client(value, wait=0) is None
    assert closed == [True]
