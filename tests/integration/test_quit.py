# SPDX-License-Identifier: GPL-3.0-only
"""The agent with the platform's real dialogs quits on Ctrl-C and SIGTERM.
Run by `make quit-test` against build/nfse-agent; needs a desktop session."""
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

AGENT = os.environ["AGENT_BIN"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QuitTest(unittest.TestCase):
    def start(self):
        self.dir = tempfile.mkdtemp()
        port = free_port()
        agent = subprocess.Popen(
            [AGENT, "--origin", "https://cascalho.example", "--port", str(port),
             "--module", "/nonexistent.so", "--data-dir", os.path.join(self.dir, "data")],
            stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                return agent
            except OSError:
                time.sleep(0.05)
        agent.kill()
        self.fail("the agent did not start listening")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def stops_on(self, sig):
        agent = self.start()
        time.sleep(0.5)
        agent.send_signal(sig)
        try:
            self.assertEqual(agent.wait(timeout=5), 0)
        except subprocess.TimeoutExpired:
            agent.kill()
            agent.wait()
            self.fail(f"the agent ignored signal {sig}")

    def test_ctrl_c(self):
        self.stops_on(signal.SIGINT)

    def test_sigterm(self):
        self.stops_on(signal.SIGTERM)


if __name__ == "__main__":
    unittest.main()
