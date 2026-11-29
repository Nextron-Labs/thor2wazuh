"""The root shell helpers of deploy/. They need Linux (GNU stat and date); run them in the lab relay:

    docker exec thorwz-thor-cloud-relay-1 sh -c 'cd /opt/thor-cloud-src/collector && /usr/bin/python3 -B -m unittest -q tests.test_deploy'

Each test runs a copy of a helper whose fixed paths, and the commands it must not run for real (systemctl,
id), point into a temporary directory. The copy fails loudly when a text to replace is not found, so a changed
helper can never touch the real files or units of the host.
"""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
AGENT_STATE = "/var/ossec/var/run/wazuh-agentd.state"
LINUX = sys.platform.startswith("linux")


def agent_state(status="connected", buffer="'0'"):
    """A wazuh-agentd.state as the agent writes it; buffer None leaves the msg_buffer line out."""
    lines = ["# State file for wazuh-agentd", "", f"status='{status}'", "", "msg_count='291611'",
             "msg_sent='292306'", "", "# Number of events currently buffered",
             "# Empty if anti-flooding mechanism is disabled"]
    if buffer is not None:
        lines.append(f"msg_buffer={buffer}")
    return "\n".join(lines) + "\n"


def copy_with(src: Path, dest: Path, replacements) -> Path:
    text = src.read_text(encoding="utf-8")
    for old, new in replacements.items():
        if old not in text:
            raise AssertionError(f"{src.name}: {old!r} not found, the test cannot isolate the helper")
        text = text.replace(old, new)
    dest.write_text(text, encoding="utf-8")
    dest.chmod(0o755)
    return dest


@unittest.skipUnless(LINUX, "the helpers need GNU stat and date (run in the lab relay)")
class AgentCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "wazuh-agentd.state"
        self.helper = copy_with(DEPLOY / "agent-connected", Path(tmp.name) / "agent-connected",
                                {AGENT_STATE: str(self.state)})

    def check(self, content, *args, age=0):
        if content is not None:
            self.state.write_text(content, encoding="utf-8")
            if age:
                past = time.time() - age
                os.utime(self.state, (past, past))
        return subprocess.run(["sh", str(self.helper), *args], capture_output=True, timeout=30).returncode

    def test_runs_only_while_connected_with_a_nearly_empty_buffer(self):
        self.assertEqual(self.check(agent_state(buffer="'0'")), 0)
        self.assertEqual(self.check(agent_state(buffer="'5000'")), 0)
        self.assertEqual(self.check(agent_state(buffer="'5001'")), 1)
        self.assertEqual(self.check(agent_state(status="disconnected")), 1)
        self.assertEqual(self.check(agent_state(status="pending")), 1)

    def test_fails_closed_without_one_buffer_number(self):
        self.assertEqual(self.check(agent_state(buffer=None)), 1)                     # no msg_buffer line
        self.assertEqual(self.check(agent_state(buffer="''")), 1)                     # client buffer disabled
        self.assertEqual(self.check(agent_state(buffer="'0'\nmsg_buffer='0'")), 1)
        self.assertEqual(self.check(agent_state(buffer="'12x'")), 1)

    def test_fails_closed_without_a_fresh_state_file(self):
        self.assertEqual(self.check(agent_state(), age=30), 0)
        self.assertEqual(self.check(agent_state(), age=61), 1)
        self.state.unlink()
        self.assertEqual(self.check(None), 1)

    def test_maximum_argument(self):
        self.assertEqual(self.check(agent_state(buffer="'0'"), "0"), 0)
        self.assertEqual(self.check(agent_state(buffer="'1'"), "0"), 1)
        self.assertNotEqual(self.check(agent_state(buffer="'0'"), "x"), 0)        # never a run on a bad maximum


@unittest.skipUnless(LINUX, "the helpers need GNU stat and date (run in the lab relay)")
class Drain(unittest.TestCase):
    """drain with stub systemctl and id commands and short waits (TIMEOUT 3 s, SETTLE 0 s, INTERVAL 1 s)."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.state, self.calls, self.bin = self.dir / "wazuh-agentd.state", self.dir / "systemctl.calls", self.dir / "bin"
        self.bin.mkdir()
        (self.bin / "systemctl").write_text(f'#!/bin/sh\necho "$*" >> {self.calls}\nexit "${{SYSTEMCTL_RC:-0}}"\n')
        (self.bin / "id").write_text('#!/bin/sh\necho "${ID_U:-0}"\n')
        for stub in self.bin.iterdir():
            stub.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}")
        check = copy_with(DEPLOY / "agent-connected", self.dir / "agent-connected", {AGENT_STATE: str(self.state)})
        self.drain = self.copy_drain(check, timeout=3, interval=1)

    def copy_drain(self, check, timeout, interval):
        """A copy of drain with short waits that runs `check` and the stub systemctl and id by their paths."""
        return copy_with(DEPLOY / "drain", self.dir / f"drain-{timeout}-{interval}", {
            "TIMEOUT=600": f"TIMEOUT={timeout}", "SETTLE=10": "SETTLE=0", "INTERVAL=6": f"INTERVAL={interval}",
            "CHECK=/usr/local/libexec/thor-cloud/agent-connected": f"CHECK={check}",
            "\nsystemctl stop ": f"\n{self.bin}/systemctl stop ", "$(id -u)": f"$({self.bin}/id -u)"})

    def drain_with(self, content, *args, **env):
        if content is not None:
            self.state.write_text(content, encoding="utf-8")
        return subprocess.run(["sh", str(self.drain), *args], capture_output=True, text=True, timeout=30,
                              env=dict(self.env, **env))

    def systemctl_calls(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_drained_when_the_agent_is_connected_and_its_buffer_empty(self):
        result = self.drain_with(agent_state(buffer="'0'"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.systemctl_calls(), ["stop thor-cloud-collector.timer thor-cloud-collector.service"])
        self.assertIn("drained", result.stdout)
        self.assertIn("systemctl start thor-cloud-collector.timer", result.stdout)

    def test_not_drained_while_events_wait_or_their_number_is_unknown(self):
        for content in (agent_state(buffer="'7'"), agent_state(buffer=None), agent_state(status="disconnected")):
            with self.subTest(content=content.splitlines()[2:]):
                result = self.drain_with(content)
                self.assertEqual(result.returncode, 1)
                self.assertIn("the timer stays stopped", result.stderr)

    def test_refuses_without_root_or_with_arguments_and_reports_a_systemctl_failure(self):
        self.assertEqual(self.drain_with(agent_state(), ID_U="1000").returncode, 2)
        self.assertEqual(self.drain_with(agent_state(), "now").returncode, 2)
        self.assertEqual(self.systemctl_calls(), [])                                 # never stopped anything
        self.assertEqual(self.drain_with(agent_state(), SYSTEMCTL_RC="5").returncode, 2)

    def test_drained_only_after_two_empty_readings_in_a_row(self):
        """One reading can come from a state file that lags (#25): a reading with events starts the count again."""
        readings, check = self.dir / "readings", self.dir / "scripted-check"
        check.write_text(f'#!/bin/sh\nrc=$(head -n 1 {readings}); tail -n +2 {readings} > {readings}.new\n'
                         f'mv {readings}.new {readings}\nexit "${{rc:-1}}"\n')
        check.chmod(0o755)
        drain = self.copy_drain(check, timeout=2, interval=0)            # interval 0: counts readings, not time
        for sequence, expected in (("0 1 0", 1), ("0 1 0 0", 0)):        # the readings' exit codes, then 1
            with self.subTest(sequence=sequence):
                readings.write_text(sequence.replace(" ", "\n") + "\n")
                result = subprocess.run(["sh", str(drain)], capture_output=True, timeout=30, env=self.env)
                self.assertEqual(result.returncode, expected)


if __name__ == "__main__":
    unittest.main()
