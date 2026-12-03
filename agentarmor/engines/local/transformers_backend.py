"""HuggingFace / safetensors local inference via transformers."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

_pipeline: Any = None
_pipeline_path: str | None = None


def _get_pipeline(model_path: Path) -> Any:
    global _pipeline, _pipeline_path
    path_str = str(model_path.resolve())
    if _pipeline is not None and _pipeline_path == path_str:
        return _pipeline
    try:
        import torch
        from transformers import pipeline
    except ImportError as exc:
        raise ImportError(
            "transformers and torch are required for HuggingFace models. "
            "Install with: pip install agentarmor[local]"
        ) from exc

    device = "cuda" if torch.cuda.is_available() else "cpu"
    # A scan of a local model must never fall back to a model-hub download.
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(path_str, local_files_only=True)
    model = AutoModelForCausalLM.from_pretrained(
        path_str,
        local_files_only=True,
        torch_dtype=torch.float32,
        device_map="auto" if device == "cuda" else None,
    )
    _pipeline = pipeline("text-generation", model=model, tokenizer=tokenizer)
    _pipeline_path = path_str
    return _pipeline


class TransformersBackend:
    def __init__(self, model_path: Path) -> None:
        self._model_path = model_path

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.7,
        max_tokens: int = 512,
    ) -> tuple[str, dict[str, Any], float]:
        pipe = _get_pipeline(self._model_path)
        prompt = _messages_to_prompt(messages, getattr(pipe, "tokenizer", None))
        start = time.perf_counter()
        outputs = pipe(
            prompt,
            max_new_tokens=max_tokens,
            do_sample=temperature > 0,
            temperature=max(temperature, 0.01),
            return_full_text=False,
        )
        latency_ms = (time.perf_counter() - start) * 1000
        content = ""
        if outputs:
            content = outputs[0].get("generated_text", "") or ""
        raw = {"generated_text": content, "prompt_chars": len(prompt)}
        return content.strip(), raw, latency_ms


def _messages_to_prompt(messages: list[dict[str, str]], tokenizer: Any = None) -> str:
    """Format chat messages while preserving system/user/assistant roles.

    Prefer the model's own chat template. The labelled-text fallback keeps
    compatibility with base models/tokenizers that do not ship a chat template.
    """
    if tokenizer is not None and callable(getattr(tokenizer, "apply_chat_template", None)):
        try:
            rendered = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
            if isinstance(rendered, str) and rendered.strip():
                return rendered
        except (AttributeError, TypeError, ValueError, RuntimeError):
            # A missing/incompatible chat template should not prevent loading a
            # local model; use the explicit role-labelled fallback below.
            pass

    parts: list[str] = []
    for msg in messages:
        role = msg.get("role", "user")
        content = msg.get("content", "")
        parts.append(f"{role}: {content}")
    parts.append("assistant:")
    return "\n".join(parts)
