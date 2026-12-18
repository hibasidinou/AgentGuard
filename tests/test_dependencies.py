"""The pinned dependencies are really installed (AG-76).

Reads the installed package metadata only: qwen_agent itself is not
imported, so this test makes no network call and starts no tool.
"""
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
