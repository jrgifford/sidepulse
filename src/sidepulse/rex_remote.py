"""Report StatusPulse status from Rex's saved machines through the local daemon.

Rex is a terminal multiplexer whose server can be local or remote. The local
watcher in ``rex.py`` follows the default local server and its event stream.
This module follows the hosts saved in Rex's host list (``rex hosts list``),
one poll per host, the same way ``herdr_remote.py`` follows Herdr's saved
machines. Remote hosts are read-only: the monitor only calls ``ls`` and
``block call ... program_status`` and never sends input or creates blocks.

Remote panes get an origin of ``Rex · <host label>`` so they can be told apart
from local panes in the status bar and menu.
"""
from __future__ import annotations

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
POLL_SECONDS = 5
RETRY_SECONDS = 20
# Long enough for an ssh host to answer, short enough that a dead host does
# not hold the service loop. The remote poll runs in its own thread.
REX_TIMEOUT = "3s"
SCOPE_PREFIX = "rex-remote:"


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


class RemoteRexMonitor:
    def __init__(self, stop: threading.Event, submit: Callable[[dict], dict]):
        self.stop = stop
        self.submit = submit
        # host id -> {scope: report}
        self.reported: dict[str, dict[str, dict]] = {}
        self.retry_at: dict[str, float] = {}

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                self.poll()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                print(f"sidepulse Rex monitor: {exc}", file=sys.stderr)
            self.stop.wait(POLL_SECONDS)

    def poll(self) -> None:
        hosts = remote_hosts()
        current = {host["id"]: host for host in hosts}
        for host_id in self.reported.keys() - current.keys():
            self.publish(host_id, {})
            self.reported.pop(host_id, None)
        self.retry_at = {host_id: value for host_id, value in self.retry_at.items() if host_id in current}

        for host_id, host in current.items():
            if self.stop.is_set():
                return
            if time.monotonic() < self.retry_at.get(host_id, 0):
                continue
            origin = clean_text(f"{ORIGIN}{host['label']}", CONTEXT_LIMITS["origin"] - 20)
            try:
                reports = self.reports_for(host["label"], origin)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                # A host that went away keeps its last state for a while, then is
                # shown as disconnected rather than a stale working value.
                self.retry_at[host_id] = time.monotonic() + RETRY_SECONDS
                self.publish(host_id, {
                    scope: {
                        **report,
                        "status": {**report["status"], "state": "idle"},
                        "context": {**report["context"], "origin": origin + " · Disconnected"},
                    }
                    for scope, report in self.reported.get(host_id, {}).items()
                })
                continue

            self.retry_at.pop(host_id, None)
            self.publish(host_id, reports)

    def reports_for(self, host_label: str, origin: str) -> dict[str, dict]:
        # -S selects a server by its label or address, not its host:<uuid> id.
        reports: dict[str, dict] = {}
        for session in _json(host_label, "ls", "--json")["sessions"]:
            session_id = session.get("session_id")
            if not isinstance(session_id, str) or not session_id:
                continue
            blocks = _json(host_label, "block", "ls", "-s", session_id, "--json")["blocks"]
            for block in blocks:
                if not isinstance(block, dict) or block.get("creator_name") != TERMINAL:
                    continue
                block_id = block.get("block_id")
                if not isinstance(block_id, str) or not block_id:
                    continue
                try:
                    reply = _json(host_label, "block", "call", "-s", session_id, "-b", block_id,
                                  "program_status")
                except subprocess.CalledProcessError:
                    continue
                status = pane_status(reply.get("records") or [])
                if status["state"] == "clear":
                    continue
                reports[SCOPE_PREFIX + block_id] = {
                    "v": 1,
                    "type": "program_status",
                    "scope": SCOPE_PREFIX + block_id,
                    "status": status,
                    "context": {"origin": origin},
                }
        return reports

    def publish(self, host_id: str, reports: dict[str, dict]) -> None:
        previous = self.reported.setdefault(host_id, {})
        for scope in previous.keys() - reports.keys():
            if self.stop.is_set():
                return
            self.submit({"v": 1, "type": "program_status", "scope": scope,
                         "status": {"state": "clear"}})
            del previous[scope]
        for scope, report in reports.items():
            if self.stop.is_set():
                return
            if previous.get(scope) != report:
                self.submit(report)
                previous[scope] = report


def monitor_remote_rex(stop: threading.Event, submit: Callable[[dict], dict],
                       binary: str | None = None) -> None:
    if binary:
        set_rex_binary(binary)
    RemoteRexMonitor(stop, submit).run()
