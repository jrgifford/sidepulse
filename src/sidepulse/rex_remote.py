"""Forward status from Rex servers on other machines through the local daemon.

The local watcher in ``rex.py`` follows the default local Rex server with one
``rex events --all --json`` stream. This module does the same for the hosts
saved in Rex's host list (``rex hosts list``), one long-lived stream per host,
so a remote host costs one connection rather than one per pane per poll.

Remote hosts are read-only: the monitor only lists sessions and reads pane
program status, and never sends input or creates blocks. Remote panes get an
origin of ``Rex · <host label>`` so they can be told apart from local panes.
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable

from .models import REMOTE_REX_ORIGIN
from .program_adapter import clean_text
from .program_status import CONTEXT_LIMITS, StatusError
from .rex import TERMINAL, pane_status

ORIGIN = REMOTE_REX_ORIGIN
SCOPE_PREFIX = "rex-remote:"
# A host that is unreachable at startup is retried this long after its stream
# ends, without blocking the other hosts.
RETRY_SECONDS = 30
REX_TIMEOUT = "3s"


def rex_binary() -> str:
    return os.environ.get("SIDEPULSE_REX_BIN", "rex")


def set_rex_binary(path: str) -> None:
    """Point the monitor at the same binary the local watcher uses."""
    os.environ["SIDEPULSE_REX_BIN"] = path


def _command(host: str | None, *args: str) -> list[str]:
    # -S takes the host's label (or an address); the internal host:<uuid> id is
    # not a server selector.
    base = [rex_binary(), "--autostart=false", f"--timeout={REX_TIMEOUT}"]
    if host:
        base += ["-S", host]
    return [*base, *args]


def _json(host: str | None, *args: str) -> object:
    output = subprocess.check_output(
        _command(host, *args),
        text=True,
        timeout=10,
        stdin=subprocess.DEVNULL,
    )
    return json.loads(output)


def remote_hosts() -> list[dict]:
    """Saved Rex hosts, excluding the local home server and non-host entries."""
    reply = _json(None, "hosts", "list", "--json")
    if not isinstance(reply, dict):
        raise StatusError("Invalid Rex host list")
    hosts = reply.get("hosts")
    if not isinstance(hosts, list):
        return []
    result = []
    for entry in hosts:
        host = entry.get("host") if isinstance(entry, dict) else None
        if not isinstance(host, dict):
            continue
        host_id = host.get("id")
        label = host.get("label")
        if (not isinstance(host_id, str) or not host_id
                or not isinstance(label, str) or not label.strip()):
            continue
        result.append({"id": host_id, "label": label})
    return result


class RemoteRexHost:
    """Follow one remote Rex server: one event stream, one sync on connect."""

    def __init__(self, host: dict, submit: Callable[[dict], dict]):
        self.host = host
        self.label = host["label"]
        self.origin = clean_text(f"{ORIGIN}{self.label}", CONTEXT_LIMITS["origin"] - 20)
        self.submit = submit
        # scope -> report last submitted for this host
        self.sent: dict[str, dict] = {}

    def publish(self, block_id: str, status: dict):
        scope = SCOPE_PREFIX + block_id
        report = {"v": 1, "type": "program_status", "scope": scope,
                  "status": status, "context": {"origin": self.origin}}
        previous = self.sent.get(scope)
        if previous is not None and previous["status"] == status:
            return
        self.submit(report)
        if status["state"] == "clear":
            self.sent.pop(scope, None)
        else:
            self.sent[scope] = report

    def sync_block(self, session_id: str, block_id: str):
        try:
            reply = _json(self.label, "block", "call", "-s", session_id, "-b", block_id,
                          "program_status")
        except subprocess.CalledProcessError:
            # A terminal can close or move between listing it and reading its status.
            # Do not replace a known status with clear unless we confirm removal.
            return
        self.publish(block_id, pane_status(reply.get("records") or []))

    def sync(self):
        blocks = {}
        for session in _json(self.label, "ls", "--json")["sessions"]:
            session_id = session.get("session_id")
            if not isinstance(session_id, str) or not session_id:
                continue
            for block in _json(self.label, "block", "ls", "-s", session_id, "--json")["blocks"]:
                if isinstance(block, dict) and block.get("creator_name") == TERMINAL:
                    block_id = block.get("block_id")
                    if isinstance(block_id, str) and block_id:
                        blocks[block_id] = session_id
        for block_id in self.sent_keys() - blocks.keys():
            self.publish(block_id, {"state": "clear"})
        for block_id, session_id in blocks.items():
            self.sync_block(session_id, block_id)

    def sent_keys(self) -> set[str]:
        return {scope.removeprefix(SCOPE_PREFIX) for scope in self.sent}

    def event(self, event: dict):
        if event.get("type") == "session_destroyed":
            self.sync()
        if event.get("type") != "session_event":
            return
        session = event.get("payload") or {}
        inner = session.get("event") or {}
        if inner.get("type") == "block_closed":
            block_id = (inner.get("payload") or {}).get("block_id")
            if isinstance(block_id, str) and block_id:
                self.publish(block_id, {"state": "clear"})
        elif inner.get("type") == "block_event":
            payload = inner.get("payload") or {}
            if (payload.get("creator_name") == TERMINAL
                    and payload.get("name") in ("program_status_changed", "program_status_removed")):
                session_id = session.get("session_id")
                block_id = payload.get("block_id")
                if isinstance(session_id, str) and isinstance(block_id, str):
                    self.sync_block(session_id, block_id)

    def clear(self):
        for block_id in self.sent_keys():
            with contextlib.suppress(OSError, StatusError):
                self.publish(block_id, {"state": "clear"})

    def run(self, stop: threading.Event):
        while not stop.is_set():
            try:
                with subprocess.Popen(
                    _command(self.label, "events", "--all", "--json"),
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                ) as events:
                    try:
                        self.sync()
                        for line in events.stdout:
                            if stop.is_set():
                                break
                            try:
                                self.event(json.loads(line))
                            except (ValueError, KeyError, TypeError):
                                continue
                    finally:
                        if events.poll() is None:
                            events.terminate()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                print(f"sidepulse Rex host {self.label}: {exc}", file=sys.stderr)
            finally:
                self.clear()
            if stop.is_set():
                return
            # A stream that ended (host asleep, ssh dropped, server restarted)
            # is retried without tearing down the other hosts.
            stop.wait(RETRY_SECONDS)


class RemoteRexMonitor:
    def __init__(self, stop: threading.Event, submit: Callable[[dict], dict]):
        self.stop = stop
        self.submit = submit
        self.hosts: dict[str, threading.Thread] = {}

    def _reap(self):
        for host_id in [hid for hid, thread in self.hosts.items() if not thread.is_alive()]:
            self.hosts.pop(host_id, None)

    def sync(self):
        """Start a stream for each saved host that does not have one."""
        self._reap()
        for host in remote_hosts():
            if host["id"] in self.hosts:
                continue
            thread = threading.Thread(
                target=RemoteRexHost(host, self.submit).run,
                args=(self.stop,),
                daemon=True,
                name=f"SidePulse Rex {host['label']}",
            )
            thread.start()
            self.hosts[host["id"]] = thread

    def run(self):
        while not self.stop.is_set():
            try:
                self.sync()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                print(f"sidepulse Rex monitor: {exc}", file=sys.stderr)
            self.stop.wait(5)

    def poll(self):
        """Compatibility name: make sure every saved host has a stream."""
        self.sync()


def monitor_remote_rex(stop: threading.Event, submit: Callable[[dict], dict],
                       binary: str | None = None) -> None:
    if binary:
        set_rex_binary(binary)
    RemoteRexMonitor(stop, submit).run()
