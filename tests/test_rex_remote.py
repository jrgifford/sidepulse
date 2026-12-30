import json
import subprocess
import threading

import pytest

from sidepulse import rex_remote
from sidepulse.program_presentation import ProgramMonitor
from sidepulse.program_status import ProgramState


def host_list(*hosts):
    return {"home": {"label": "", "endpoint": "unix:///tmp/sock", "this_machine": True},
            "hosts": [{"host": {"id": host_id, "label": label, "endpoints": ["ssh://x"]}}
                      for host_id, label in hosts]}


def session_list(*session_ids):
    return {"sessions": [{"session_id": session_id, "label": "s"} for session_id in session_ids]}


def block_list(*block_ids):
    return {"blocks": [{"block_id": block_id, "creator_name": rex_remote.TERMINAL}
                       for block_id in block_ids]}


def status_records(records):
    return {"records": records}


# The monitor selects hosts by label (rex -S takes a label or address), while
# the saved host id is only the internal dict key.
HOST_A = "Rome"
HOST_B = "Roosevelt"


def fake_rex(hosts, sessions, blocks, records, calls, unreachable=()):
    """Build a ``_json`` replacement. ``calls`` collects (host, args)."""

    def _json(host, *args):
        calls.append((host, args))
        if host in unreachable:
            raise subprocess.TimeoutExpired(args, 3)
        if args == ("hosts", "list", "--json"):
            return hosts
        if args == ("ls", "--json"):
            return session_list(*sessions.get(host, ()))
        if args[:2] == ("block", "ls"):
            session_id = args[args.index("-s") + 1]
            return block_list(*blocks.get((host, session_id), ()))
        if args[:2] == ("block", "call"):
            session_id = args[args.index("-s") + 1]
            block_id = args[args.index("-b") + 1]
            return status_records(records.get((host, session_id, block_id), ()))
        raise AssertionError(args)

    return _json


def test_remote_hosts_ignores_home_and_bad_entries(monkeypatch):
    def _json(host_id, *args):
        assert host_id is None and args == ("hosts", "list", "--json")
        return {
            "home": {"label": "", "this_machine": True},
            "hosts": [
                {"host": {"id": "host:a", "label": "Rome"}},
                {"host": {"id": "host:b", "label": ""}},
                {"host": {"id": "", "label": "Broken"}},
                {"host": "nope"},
                "bad",
            ],
        }

    monkeypatch.setattr(rex_remote, "_json", _json)
    assert rex_remote.remote_hosts() == [{"id": "host:a", "label": "Rome"}]


def test_poll_reports_remote_panes_with_host_origin(monkeypatch):
    hosts = host_list(("host:a", HOST_A), ("host:b", HOST_B))
    sessions = {HOST_A: ("session:1",), HOST_B: ("session:2",)}
    blocks = {(HOST_A, "session:1"): ("block:1",), (HOST_B, "session:2"): ("block:2",)}
    records = {
        (HOST_A, "session:1", "block:1"): (
            {"state": "working", "app": "pi", "title": "Private"},
        ),
        (HOST_B, "session:2", "block:2"): ({"state": "blocked", "kind": "permission"},),
    }
    calls = []
    monkeypatch.setattr(rex_remote, "_json", fake_rex(hosts, sessions, blocks, records, calls))
    state = ProgramState(publisher="test")
    monitor = rex_remote.RemoteRexMonitor(threading.Event(), state.submit)

    monitor.poll()
    active = {row.origin: row for row in state.statuses()}
    assert set(active) == {"Rex · Rome", "Rex · Roosevelt"}
    assert active["Rex · Rome"].mode.value == "working"
    assert active["Rex · Rome"].provider == "pi"
    assert active["Rex · Roosevelt"].mode.value == "waiting_for_input"
    # Titles and messages from the remote pane are never forwarded.
    assert all(row.message is None for row in active.values())
    # Each block gets its own scope.
    assert active["Rex · Rome"].agent_id != active["Rex · Roosevelt"].agent_id

    # A second poll with unchanged data submits nothing.
    snapshot = state.statuses()
    monitor.poll()
    assert state.statuses() == snapshot


def test_malformed_pane_records_are_skipped(monkeypatch):
    hosts = host_list(("host:a", HOST_A))
    sessions = {HOST_A: ("session:1",)}
    blocks = {(HOST_A, "session:1"): ("block:1",)}
    records = {
        (HOST_A, "session:1", "block:1"): (
            {"state": "unknown-state"},
            {"state": "blocked", "kind": "bogus", "app": "bad app with spaces"},
        ),
    }
    monkeypatch.setattr(
        rex_remote, "_json", fake_rex(hosts, sessions, blocks, records, []),
    )
    state = ProgramState(publisher="test")
    rex_remote.RemoteRexMonitor(threading.Event(), state.submit).poll()
    rows = state.statuses()
    # The unknown state is dropped; an invalid app and kind are not forwarded,
    # but the blocked state itself still counts.
    assert [row.mode.value for row in rows] == ["waiting_for_input"]
    assert rows[0].provider == "program"


def test_unreachable_host_is_marked_disconnected_and_retried(monkeypatch):
    hosts = host_list(("host:a", HOST_A))
    sessions = {HOST_A: ("session:1",)}
    blocks = {(HOST_A, "session:1"): ("block:1",)}
    records = {(HOST_A, "session:1", "block:1"): ({"state": "working", "app": "pi"},)}
    calls = []
    unreachable = set()
    now = [100.0]
    monkeypatch.setattr(
        rex_remote, "_json", fake_rex(hosts, sessions, blocks, records, calls, unreachable),
    )
    monkeypatch.setattr(rex_remote, "time",
                        type("T", (), {"monotonic": staticmethod(lambda: now[0])}))
    state = ProgramState(publisher="test")
    monitor = rex_remote.RemoteRexMonitor(threading.Event(), state.submit)

    monitor.poll()
    assert [(row.origin, row.mode.value) for row in state.statuses()] == [("Rex · Rome", "working")]

    unreachable.add(HOST_A)
    monitor.poll()
    assert [(row.origin, row.mode.value) for row in state.statuses()] == [
        ("Rex · Rome · Disconnected", "idle_ready"),
    ]
    # No per-host poll until the retry window passes; only the host list is read.
    previous = [call for call in calls if call[1] != ("hosts", "list", "--json")]
    monitor.poll()
    assert [call for call in calls if call[1] != ("hosts", "list", "--json")] == previous

    unreachable.clear()
    now[0] += rex_remote.RETRY_SECONDS
    monitor.poll()
    assert [(row.origin, row.mode.value) for row in state.statuses()] == [("Rex · Rome", "working")]


def test_disappearing_host_clears_its_panes(monkeypatch):
    hosts = host_list(("host:a", HOST_A))
    sessions = {HOST_A: ("session:1",)}
    blocks = {(HOST_A, "session:1"): ("block:1",)}
    records = {(HOST_A, "session:1", "block:1"): ({"state": "working", "app": "pi"},)}
    current_hosts = [hosts]
    monkeypatch.setattr(
        rex_remote, "_json", fake_rex(None, sessions, blocks, records, []),
    )
    original = rex_remote._json

    def _json(host_id, *args):
        if args == ("hosts", "list", "--json"):
            return current_hosts[0]
        return original(host_id, *args)

    monkeypatch.setattr(rex_remote, "_json", _json)
    state = ProgramState(publisher="test")
    monitor = rex_remote.RemoteRexMonitor(threading.Event(), state.submit)
    monitor.poll()
    assert len(state.statuses()) == 1

    current_hosts[0] = {"home": {}, "hosts": []}
    monitor.poll()
    snapshot = ProgramMonitor(state).snapshot()
    assert not snapshot.statuses
    assert not snapshot.stale_statuses


def test_host_list_failure_is_caught_by_run(monkeypatch):
    import time

    def _json(host_id, *args):
        raise subprocess.TimeoutExpired(args, 3)

    monkeypatch.setattr(rex_remote, "_json", _json)
    state = ProgramState(publisher="test")
    stop = threading.Event()

    def finish():
        stop.set()

    threading.Timer(0.1, finish).start()
    monitor = rex_remote.RemoteRexMonitor(stop, state.submit)
    monitor.run()
    # run() swallows the timeout and keeps going; nothing was submitted.
    assert not state.statuses()
