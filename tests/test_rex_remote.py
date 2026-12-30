import json
import subprocess
import threading

import pytest

from sidepulse import rex_remote
from sidepulse.program_presentation import ProgramMonitor
from sidepulse.program_status import ProgramState


HOST_A = "Rome"
HOST_B = "Roosevelt"


def host_list(*hosts):
    return {"home": {"label": "", "endpoint": "unix:///tmp/sock", "this_machine": True},
            "hosts": [{"host": {"id": "host:" + label, "label": label, "endpoints": ["ssh://x"]}}
                      for label in hosts]}


def session_list(*session_ids):
    return {"sessions": [{"session_id": session_id, "label": "s"} for session_id in session_ids]}


def block_list(*block_ids):
    return {"blocks": [{"block_id": block_id, "creator_name": rex_remote.TERMINAL}
                       for block_id in block_ids]}


def fake_rex(host, sessions=None, blocks=None, records=None, calls=None, unreachable=()):
    """Return a ``_json`` replacement for one host. ``calls`` collects args."""
    sessions = sessions or {}
    blocks = blocks or {}
    records = records or {}
    calls = calls if calls is not None else []

    def _json(label, *args):
        calls.append(args)
        if args == ("hosts", "list", "--json"):
            return host_list(*host)
        if label in unreachable:
            raise subprocess.TimeoutExpired(args, 3)
        if args == ("ls", "--json"):
            return session_list(*sessions.get(label, ()))
        if args[:2] == ("block", "ls"):
            session_id = args[args.index("-s") + 1]
            return block_list(*blocks.get((label, session_id), ()))
        if args[:2] == ("block", "call"):
            session_id = args[args.index("-s") + 1]
            block_id = args[args.index("-b") + 1]
            return {"records": list(records.get((label, session_id, block_id), ()))}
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


def test_host_follows_one_stream_and_syncs_on_connect(monkeypatch):
    hosts = host_list(HOST_A)
    sessions = {HOST_A: ("session:1",)}
    blocks = {(HOST_A, "session:1"): ("block:1",)}
    records = {(HOST_A, "session:1", "block:1"): ({"state": "working", "app": "pi", "title": "Private"},)}
    calls = []
    monkeypatch.setattr(rex_remote, "_json", fake_rex(hosts, sessions, blocks, records, calls))
    state = ProgramState(publisher="test")
    host = rex_remote.RemoteRexHost({"id": "host:" + HOST_A, "label": HOST_A}, state.submit)

    host.sync()
    rows = state.statuses()
    assert len(rows) == 1
    assert rows[0].origin == "Rex · Rome"
    assert rows[0].mode.value == "working"
    assert rows[0].provider == "pi"
    # Titles and messages from the remote pane are never forwarded.
    assert rows[0].message is None
    # One connection: ls, block ls, block call, in that order, for this host.
    assert calls == [
        ("ls", "--json"),
        ("block", "ls", "-s", "session:1", "--json"),
        ("block", "call", "-s", "session:1", "-b", "block:1", "program_status"),
    ]


def test_pane_status_event_updates_and_clear(monkeypatch):
    hosts = host_list(HOST_A)
    sessions = {HOST_A: ("session:1",)}
    blocks = {(HOST_A, "session:1"): ("block:1",)}
    records = {(HOST_A, "session:1", "block:1"): ({"state": "working", "app": "pi"},)}
    calls = []
    monkeypatch.setattr(rex_remote, "_json", fake_rex(hosts, sessions, blocks, records, calls))
    state = ProgramState(publisher="test")
    host = rex_remote.RemoteRexHost({"id": "host:" + HOST_A, "label": HOST_A}, state.submit)
    host.sync()
    assert len(state.statuses()) == 1

    host.event({"type": "session_event", "payload": {"session_id": "session:1", "event": {
        "type": "block_event", "payload": {
            "name": "program_status_removed", "creator_name": rex_remote.TERMINAL,
            "block_id": "block:1"}}}})
    records.clear()
    host.sync_block("session:1", "block:1")
    snapshot = ProgramMonitor(state).snapshot()
    assert not snapshot.statuses
    assert not snapshot.stale_statuses


def test_block_closed_clears_and_unknown_events_are_ignored(monkeypatch):
    hosts = host_list(HOST_A)
    sessions = {HOST_A: ("session:1",)}
    blocks = {(HOST_A, "session:1"): ("block:1",)}
    records = {(HOST_A, "session:1", "block:1"): ({"state": "working", "app": "pi"},)}
    monkeypatch.setattr(
        rex_remote, "_json", fake_rex(hosts, sessions, blocks, records, []),
    )
    state = ProgramState(publisher="test")
    host = rex_remote.RemoteRexHost({"id": "host:" + HOST_A, "label": HOST_A}, state.submit)
    host.sync()
    for event in ({}, {"type": "client_joined"}, {"type": "session_event"},
                  {"type": "session_event", "payload": {}},
                  {"type": "session_event", "payload": {"event": {}}}):
        host.event(event)  # must not raise
    host.event({"type": "session_event", "payload": {"event": {
        "type": "block_closed", "payload": {"block_id": "block:1"}}}})
    assert not ProgramMonitor(state).snapshot().statuses


def test_malformed_pane_records_are_skipped(monkeypatch):
    hosts = host_list(HOST_A)
    sessions = {HOST_A: ("session:1",)}
    blocks = {(HOST_A, "session:1"): ("block:1",)}
    records = {(HOST_A, "session:1", "block:1"): (
        {"state": "unknown-state"},
        {"state": "blocked", "kind": "bogus", "app": "bad app with spaces"},
    )}
    monkeypatch.setattr(
        rex_remote, "_json", fake_rex(hosts, sessions, blocks, records, []),
    )
    state = ProgramState(publisher="test")
    rex_remote.RemoteRexHost({"id": "host:" + HOST_A, "label": HOST_A}, state.submit).sync()
    rows = state.statuses()
    # The unknown state is dropped; an invalid app and kind are not forwarded,
    # but the blocked state itself still counts.
    assert [row.mode.value for row in rows] == ["waiting_for_input"]
    assert rows[0].provider == "program"


def test_monitor_starts_one_stream_per_saved_host(monkeypatch):
    monkeypatch.setattr(rex_remote, "_json", fake_rex([HOST_A, HOST_B], {}, {}, {}, []))
    started = []
    original = rex_remote.RemoteRexHost.run

    def run(self, stop):
        started.append(self.label)
        while not stop.is_set():
            stop.wait(0.01)

    monkeypatch.setattr(rex_remote.RemoteRexHost, "run", run)
    stop = threading.Event()
    monitor = rex_remote.RemoteRexMonitor(stop, lambda report: None)
    monitor.sync()
    assert sorted(started) == [HOST_A, HOST_B]
    # A second sync does not start another stream for the same host.
    monitor.sync()
    assert sorted(started) == [HOST_A, HOST_B]
    stop.set()


def test_monitor_reaps_a_finished_host_and_restarts_it(monkeypatch):
    monkeypatch.setattr(rex_remote, "_json", fake_rex([HOST_A], {}, {}, {}, []))
    runs = []
    gate = threading.Event()

    def run(self, stop):
        runs.append(self.label)
        gate.wait(2)

    monkeypatch.setattr(rex_remote.RemoteRexHost, "run", run)
    stop = threading.Event()
    monitor = rex_remote.RemoteRexMonitor(stop, lambda report: None)
    monitor.sync()
    assert runs == [HOST_A]
    gate.set()
    for _ in range(100):
        if not monitor.hosts.get("host:" + HOST_A, threading.Thread()).is_alive():
            break
        __import__("time").sleep(0.01)
    monitor.sync()  # the stream ended; a new one starts
    assert runs == [HOST_A, HOST_A]
    stop.set()


def test_host_stream_failure_is_retried_and_cleared(monkeypatch):
    monkeypatch.setattr(rex_remote, "_json", fake_rex(host_list(HOST_A), {}, {}, {}, [],
                                                       unreachable=(HOST_A,)))
    state = ProgramState(publisher="test")
    host = rex_remote.RemoteRexHost({"id": "host:" + HOST_A, "label": HOST_A}, state.submit)
    host.sent = {"rex-remote:block:1": {"v": 1, "status": {"state": "working"}}}
    with pytest.raises(subprocess.TimeoutExpired):
        host.sync()
    host.clear()
    assert not host.sent
