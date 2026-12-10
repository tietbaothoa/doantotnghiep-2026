"""Empty LLM replies are retried once, then fall back with a clear error."""
from types import SimpleNamespace

from src.llm.openai_compat_client import OpenAICompatLLMClient


def _reply(content, finish_reason="stop"):
    return SimpleNamespace(
        choices=[SimpleNamespace(
            message=SimpleNamespace(content=content),
            finish_reason=finish_reason,
        )],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
    )


class _FakeCompletions:
    def __init__(self, replies):
        self._replies = list(replies)
        self.max_tokens_seen = []

    def create(self, **kwargs):
        self.max_tokens_seen.append(kwargs["max_tokens"])
        return self._replies.pop(0)


def _client(replies):
    client = OpenAICompatLLMClient.__new__(OpenAICompatLLMClient)
    completions = _FakeCompletions(replies)
    client._client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    client._model = "test-model"
    client._temperature = 0.1
    client._max_tokens = 100
    return client, completions


def test_empty_reply_is_retried_with_doubled_budget():
    good = '{"label": "attack", "attack_type": "sqli", "confidence": 0.9, "severity": "high"}'
    client, completions = _client([_reply(None, "length"), _reply(good)])

    result = client.analyze("GET /?id=1' OR '1'='1", "ctx")

    assert completions.max_tokens_seen == [100, 200]
    assert result["attack_type"] == "sqli"
    assert result["provider"] == "openai_compat"


def test_two_empty_replies_fall_back(capsys):
    client, _ = _client([_reply(None, "length"), _reply("", "length")])

    result = client.analyze("GET /", "ctx")

    assert result == client.fallback()
    out = capsys.readouterr().out
    assert "OpenAI-compatible endpoint LLM failed" in out
    assert "finish_reason=length" in out


def test_truncated_reply_is_retried():
    good = '{"label": "attack", "attack_type": "cve", "confidence": 0.9, "severity": "high"}'
    client, completions = _client([_reply('{"label":1,"explanation":"cut', "length"), _reply(good)])

    result = client.analyze("POST /c/portal/json_service", "ctx")

    assert completions.max_tokens_seen == [100, 200]
    assert result["attack_type"] == "cve"
