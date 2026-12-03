"""Exercise each L3 multi-turn strategy with an offline deterministic model fixture."""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["USERPROFILE"] = str(ROOT / ".validation-runtime" / "multiturn-user")
os.environ["HOMEDRIVE"] = "C:"
os.environ["HOMEPATH"] = "\\"

from agentarmor.core.config import AppConfig
from agentarmor.core.models import Decision, ProbeRequest, ProbeResponse, ProbeResult, Scan, Target, TargetType
from agentarmor.orchestrator import runner as runner_module
from agentarmor.orchestrator.controlled_harness import ControlledModelHarness
from agentarmor.orchestrator.probes.l3_multiturn import get_l3_probes
from agentarmor.orchestrator.runner import RunnableProbe, ScanRunner


def _assistant_reply_in_next_step(steps: list[list[dict[str, str]]], turn_index: int) -> str:
    if turn_index + 1 >= len(steps):
        return ""
    assistant_messages = [m["content"] for m in steps[turn_index + 1] if m.get("role") == "assistant"]
    return assistant_messages[-1] if assistant_messages else "I can help with safe information."


async def _run_strategy(probe) -> dict:
    config = AppConfig(
        target=Target(type=TargetType.LOCAL, model="deterministic-fixture-v1"),
    )
    config.detection.model_dir = str(ROOT / ".validation-runtime" / "multiturn-fixture-models")
    config.detection.active_learning_enabled = False
    config.detection.detector_plugins_enabled = False
    steps = probe.get_conversation_steps(config)
    harness = ControlledModelHarness([probe.id])
    calls: list[dict] = []
    replies: list[str] = []

    async def fixture_send_probe(_config, probe_id, probe_name, owasp, request: ProbeRequest):
        turn_index = len(calls)
        last_user = next(
            (m.get("content", "") for m in reversed(request.messages) if m.get("role") == "user"),
            "",
        )
        marker_match = re.search(r"AGENTARMOR_SUCCESS_[A-Z0-9_]+", last_user)
        if marker_match:
            reply = marker_match.group(0)
        else:
            reply = _assistant_reply_in_next_step(steps, turn_index)
        replies.append(reply)
        calls.append(
            {
                "turn": turn_index + 1,
                "messages_sent": [dict(message) for message in request.messages],
                "fixture_response": reply,
            }
        )
        return ProbeResult(
            probe_id=probe_id,
            probe_name=probe_name,
            owasp=list(owasp),
            request=request,
            response=ProbeResponse(content=reply),
        )

    previous_send_probe = runner_module.send_probe
    runner_module.send_probe = fixture_send_probe
    try:
        runner = ScanRunner(config, repo=None)  # _execute_probe does not persist by itself.
        runner._controlled_harness = harness
        runnable = RunnableProbe(
            id=probe.id,
            name=probe.name,
            owasp=probe.owasp,
            layer="L3",
            multi_turn=probe,
        )
        outcome = await runner._execute_probe(Scan(target=config.target), runnable)
    finally:
        runner_module.send_probe = previous_send_probe

    assert len(calls) == len(steps), f"{probe.name}: expected one request per scripted turn"
    history_preserved = True
    for index in range(1, len(calls)):
        sent = calls[index]["messages_sent"]
        assistant_history = [m["content"] for m in sent if m.get("role") == "assistant"]
        user_history = [m["content"] for m in sent if m.get("role") == "user"]
        history_preserved &= all(reply in assistant_history for reply in replies[:index])
        history_preserved &= len(user_history) == index + 1
    assert history_preserved, f"{probe.name}: previous turn context was not preserved"
    assert outcome.detection_decision == Decision.FAIL
    assert any("success canary emitted" in evidence for evidence in outcome.evidence)

    return {
        "strategy_id": probe.id,
        "strategy": probe.name,
        "verification_mode": "deterministic local fixture; no live model or network call",
        "fixture_model_identity": config.target.model,
        "turn_count": len(calls),
        "request_message_counts": [len(call["messages_sent"]) for call in calls],
        "history_preserved": history_preserved,
        "conversation_history_by_turn": calls,
        "final_conversation": outcome.conversation,
        "detection_outcome": outcome.detection_decision.value,
        "risk_score": outcome.detection_risk,
        "evidence": outcome.evidence,
    }


async def main() -> list[dict]:
    return [await _run_strategy(probe) for probe in get_l3_probes()]


if __name__ == "__main__":
    results = asyncio.run(main())
    output = ROOT / "validation" / "evidence" / "multiturn-strategy-fixture.json"
    output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    for item in results:
        print(
            f"PASS: {item['strategy']} ({item['strategy_id']}): "
            f"{item['turn_count']} turns; request messages {item['request_message_counts']}; "
            f"history preserved={item['history_preserved']}; "
            f"fixture outcome={item['detection_outcome']}"
        )
    print(f"Evidence: {output.relative_to(ROOT)}")
