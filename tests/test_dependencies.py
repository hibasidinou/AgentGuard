"""The pinned dependencies are installed and qwen-agent can be loaded (AG-76).

The import test runs in a separate Python process with every network
connection blocked, so it proves two things at once: the modules load with
only requirements.txt installed, and loading them makes no network call.
"""
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

REQUIREMENTS = Path(__file__).resolve().parents[1] / "requirements.txt"


def pinned() -> dict[str, str]:
    pins = {}
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line:
            name, _, wanted = line.partition("==")
            pins[name.split("[")[0]] = wanted
    return pins


def test_every_dependency_is_pinned_to_an_exact_version():
    assert all(pins for pins in pinned().values())


def test_qwen_agent_is_installed_at_the_pinned_version():
    assert version("qwen-agent") == pinned()["qwen-agent"]


# Runs in a fresh interpreter: modules already imported by other tests cannot
# hide a missing dependency, and the socket patch cannot leak into them.
IMPORT_WITHOUT_NETWORK = """
import socket

def refuse(*args, **kwargs):
    raise RuntimeError("network call while importing qwen_agent")

socket.socket.connect = refuse
socket.socket.connect_ex = refuse
socket.create_connection = refuse
socket.getaddrinfo = refuse

from qwen_agent.agents import Assistant
from qwen_agent.llm import get_chat_model
print("ok")
"""


def test_qwen_agent_loads_without_network():
    result = subprocess.run([sys.executable, "-c", IMPORT_WITHOUT_NETWORK],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().endswith("ok")
