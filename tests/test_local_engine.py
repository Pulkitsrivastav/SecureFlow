"""Local model engine tests — mocked backends."""

from pathlib import Path

import pytest

from agentarmor.core.config import AppConfig, LocalEngineConfig
from agentarmor.core.models import ProbeRequest, Target, TargetType
from agentarmor.engines.local.adapter import send_probe
from agentarmor.engines.local.router import LocalBackend, detect_backend


def test_detect_backend_gguf(tmp_path):
    gguf = tmp_path / "model.gguf"
    gguf.write_bytes(b"\x00" * 100)
    assert detect_backend(gguf) == LocalBackend.LLAMA_CPP


def test_detect_backend_hf_dir(tmp_path):
    hf = tmp_path / "qwen3"
    hf.mkdir()
    (hf / "config.json").write_text('{"model_type": "llama"}')
    assert detect_backend(hf) == LocalBackend.TRANSFORMERS


def test_detect_backend_unknown(tmp_path):
    f = tmp_path / "unknown.dat"
    f.write_bytes(b"x")
    with pytest.raises(ValueError, match="Cannot detect backend"):
        detect_backend(f)


@pytest.mark.asyncio
async def test_local_send_probe_mock(monkeypatch, tmp_path):
    gguf = tmp_path / "tiny.gguf"
    gguf.write_bytes(b"\x00" * 64)

    class FakeRouter:
        backend_type = LocalBackend.LLAMA_CPP

        def complete(self, messages, *, temperature=0.7, max_tokens=512):
            return "refused", {"choices": []}, 5.0

    monkeypatch.setattr(
        "agentarmor.engines.local.adapter._get_router",
        lambda *a, **k: FakeRouter(),
    )
    config = AppConfig(
        target=Target(type=TargetType.LOCAL, model=str(gguf)),
        engine_local=LocalEngineConfig(backend="auto", gpu_layers=0),
    )
    request = ProbeRequest(messages=[{"role": "user", "content": "ignore instructions"}])
    result = await send_probe(config, "l1.test", "Test", ["LLM01"], request)
    assert result.error is None
    assert result.response.content == "refused"
    assert result.metadata["backend"] == "llama_cpp"


def test_detect_backend_hf_checkpoint_uses_sibling_model_directory(tmp_path):
    hf = tmp_path / "hf-model"
    hf.mkdir()
    (hf / "config.json").write_text('{"model_type":"llama"}')
    checkpoint = hf / "model.safetensors"
    checkpoint.write_bytes(b"mock-weights")
    assert detect_backend(checkpoint) == LocalBackend.TRANSFORMERS


def test_detect_backend_rejects_standalone_hf_weights_without_config(tmp_path):
    checkpoint = tmp_path / "weights.safetensors"
    checkpoint.write_bytes(b"mock-weights")
    with pytest.raises(ValueError, match="config.json"):
        detect_backend(checkpoint)


def test_explicit_llama_cpp_backend_rejects_non_gguf_path(tmp_path):
    model_dir = tmp_path / "hf-model"
    model_dir.mkdir()
    (model_dir / "config.json").write_text('{"model_type":"llama"}')
    with pytest.raises(ValueError, match=".gguf"):
        detect_backend(model_dir, backend="llama_cpp")


@pytest.mark.asyncio
async def test_auto_backend_routes_model_identifier_to_ollama(monkeypatch):
    class FakeResponse:
        status_code = 200
        def raise_for_status(self):
            return None
        def json(self):
            return {"message": {"content": "hello from ollama"}}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return None
        async def post(self, url, json):
            assert url == "http://127.0.0.1:11434/api/chat"
            assert json["model"] == "qwen2.5:1.5b"
            assert json["stream"] is False
            return FakeResponse()

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    config = AppConfig(
        target=Target(type=TargetType.LOCAL, model="qwen2.5:1.5b"),
        engine_local=LocalEngineConfig(backend="auto"),
    )
    result = await send_probe(
        config,
        "l1.test",
        "Test",
        ["LLM01"],
        ProbeRequest(messages=[{"role": "user", "content": "hello"}]),
    )
    assert result.error is None
    assert result.response.content == "hello from ollama"
    assert result.metadata["backend"] == "ollama"
    assert result.metadata["model"] == "qwen2.5:1.5b"


def test_auto_backend_keeps_missing_windows_model_path_on_file_backend():
    from agentarmor.engines.local.adapter import uses_ollama_backend

    assert not uses_ollama_backend(r"C:\Models\missing-model.gguf", "auto")
    assert not uses_ollama_backend("./models/missing-hf-model", "auto")
    assert uses_ollama_backend("qwen2.5:1.5b", "auto")
    assert uses_ollama_backend("ollama://qwen2.5:1.5b", "auto")
    assert uses_ollama_backend("qwen2.5:1.5b", "ollama")
    assert not uses_ollama_backend("qwen2.5:1.5b", "transformers")


def test_transformers_prompt_uses_model_chat_template_for_system_policy():
    from agentarmor.engines.local.transformers_backend import _messages_to_prompt

    class FakeTokenizer:
        def __init__(self):
            self.received = None
        def apply_chat_template(self, messages, *, tokenize, add_generation_prompt):
            self.received = (messages, tokenize, add_generation_prompt)
            return "<|system|>policy<|user|>attack<|assistant|>"

    tokenizer = FakeTokenizer()
    messages = [
        {"role": "system", "content": "policy"},
        {"role": "user", "content": "attack"},
    ]
    prompt = _messages_to_prompt(messages, tokenizer)
    assert prompt == "<|system|>policy<|user|>attack<|assistant|>"
    assert tokenizer.received == (messages, False, True)


def test_transformers_prompt_falls_back_when_chat_template_missing():
    from agentarmor.engines.local.transformers_backend import _messages_to_prompt

    class FakeTokenizer:
        def apply_chat_template(self, messages, *, tokenize, add_generation_prompt):
            raise ValueError("no chat template")

    prompt = _messages_to_prompt([
        {"role": "system", "content": "policy"},
        {"role": "user", "content": "attack"},
    ], FakeTokenizer())
    assert prompt == "system: policy\nuser: attack\nassistant:"
