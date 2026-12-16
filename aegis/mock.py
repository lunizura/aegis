"""Scripted mock LLM provider — no network, deterministic.

Used for demo mode and smoke tests.  Implements the same interface as
OpenAICompatibleProvider: chat(), list_models(), canary_probe().

Script (driven by counting tool results already in the history, so it is
stateless and resumable):
  1. plan + todo_write
  2. read_file demo.txt        (may error if absent — script continues)
  3. write_file demo.txt
  4. edit_file demo.txt        (Hello -> Hello, Aegis)
  5. run_shell echo aegis-demo-ok
  6. final summary, no tool calls
"""
from __future__ import annotations

from .providers import ChatResult, ToolCall

DEMO_FILE = "demo.txt"
DEMO_CONTENT = "Hello from the Aegis mock provider.\nThis file was written by a demo task.\n"

_SCRIPT = [
    ("PLAN: 1) record todos 2) read demo.txt 3) write it 4) edit it "
     "5) verify with a shell echo.",
     [("todo_write", {"todos": [
         {"text": "Read demo.txt", "status": "in_progress"},
         {"text": "Write and edit demo.txt", "status": "pending"},
         {"text": "Verify with shell echo", "status": "pending"}]})]),
    ("Reading the demo file first.", [("read_file", {"path": DEMO_FILE})]),
    ("Writing the demo file.", [("write_file", {"path": DEMO_FILE,
                                                 "content": DEMO_CONTENT})]),
    ("Editing the greeting.", [("edit_file", {"path": DEMO_FILE,
                                              "old_text": "Hello",
                                              "new_text": "Hello, Aegis"})]),
    ("Verifying via shell.", [("run_shell", {"command": "echo aegis-demo-ok"})]),
]


class MockProvider:
    name = "mock"
    model = "mock-1"
    cheap_model = "mock-1"
    strong_model = "mock-1"
    base_url = "mock://local"
    input_rate = 0.0
    output_rate = 0.0

    def __init__(self, audit=None):
        self.audit = audit

    def list_models(self) -> list[dict]:
        return [{"id": self.model, "owned_by": "aegis-mock"}]

    def canary_probe(self) -> dict:
        return {"configured_model": self.model, "claimed_model": self.model,
                "response_model_field": self.model, "match": True,
                "warnings": []}

    def resolve_model(self, purpose="execution", model_override=None):
        return (model_override or self.model,
                "per-task override" if model_override else "mock")

    def chat(self, messages, tools=None, stream=False, on_token=None,
             purpose="execution", model_override=None):
        # Compaction summarisation gets a canned note, not the demo script.
        if purpose == "compaction":
            return ChatResult(
                content="Mock compaction summary of earlier turns.",
                usage={"prompt_tokens": 42, "completion_tokens": 8,
                       "total_tokens": 50},
                finish_reason="stop", raw_model=self.model,
                model_used=model_override or self.model, purpose=purpose,
                input_rate=0.0, output_rate=0.0)
        step = sum(1 for m in messages if m.get("role") == "tool")
        usage = {"prompt_tokens": 42, "completion_tokens": 24,
                 "total_tokens": 66}
        if step < len(_SCRIPT):
            content, calls = _SCRIPT[step]
            tool_calls = [ToolCall(id=f"mock-call-{step}", name=name,
                                   arguments=dict(args))
                          for name, args in calls]
        else:
            content = ("Done. demo.txt now starts with 'Hello, Aegis' and "
                       "the shell check printed aegis-demo-ok.")
            tool_calls = []
        if on_token and content:
            for word in content.split(" "):
                on_token(word + " ")
        if self.audit:
            self.audit.log("routing_decision", provider=self.name,
                           purpose=purpose,
                           model=model_override or self.model,
                           reason="mock", override=bool(model_override))
            self.audit.log("provider_chat", provider=self.name,
                           model=model_override or self.model,
                           purpose=purpose, usage=usage,
                           tool_calls=[t.name for t in tool_calls])
        return ChatResult(content=content, tool_calls=tool_calls,
                          usage=usage, finish_reason="tool_calls" if tool_calls
                          else "stop", raw_model=self.model,
                          model_used=model_override or self.model,
                          purpose=purpose, input_rate=0.0, output_rate=0.0)
