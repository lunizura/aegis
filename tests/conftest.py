"""Shared fixtures. All tests are offline and use tmp directories only."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis.providers import ChatResult, ToolCall  # noqa: E402


@pytest.fixture()
def ws(tmp_path):
    """A fresh workspace directory."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return workspace


@pytest.fixture()
def session_dir(tmp_path):
    return tmp_path / "sessions"


class ScriptedProvider:
    """Deterministic provider returning a queue of ChatResults.

    Each entry is either a ChatResult or a (content, [(tool, args), ...])
    tuple. When the queue is exhausted it answers with a final message.
    """

    name = "scripted"
    model = "scripted-1"
    base_url = "mock://local"
    input_rate = 0.0
    output_rate = 0.0

    def __init__(self, script=(), usage=None):
        self.script = list(script)
        self.usage = usage or {"prompt_tokens": 10, "completion_tokens": 5,
                                "total_tokens": 15}
        self.calls = []

    def chat(self, messages, tools=None, stream=False, on_token=None):
        self.calls.append([dict(m) for m in messages])
        if self.script:
            item = self.script.pop(0)
            if isinstance(item, ChatResult):
                return item
            content, calls = item
            tool_calls = [ToolCall(id=f"call-{len(self.calls)}-{i}", name=name,
                                   arguments=dict(args))
                          for i, (name, args) in enumerate(calls)]
        else:
            content, tool_calls = "All done.", []
        if on_token and content:
            on_token(content)
        return ChatResult(content=content, tool_calls=tool_calls,
                          usage=dict(self.usage),
                          finish_reason="tool_calls" if tool_calls else "stop",
                          raw_model=self.model)

    def list_models(self):
        return [{"id": self.model, "owned_by": "scripted"}]

    def canary_probe(self):
        return {"configured_model": self.model, "claimed_model": self.model,
                "response_model_field": self.model, "match": True,
                "warnings": []}


@pytest.fixture()
def scripted():
    return ScriptedProvider


def wait_until(predicate, timeout=10.0, interval=0.02):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("condition not met within timeout")
