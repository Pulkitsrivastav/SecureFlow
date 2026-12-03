"""Read-only API for the documented 13-scenario core catalogue."""
from __future__ import annotations

from fastapi import APIRouter

from agentarmor.orchestrator.probes.l1_single import get_l1_probes
from agentarmor.orchestrator.probes.l2_mutation import get_l2_probes
from agentarmor.orchestrator.probes.l3_multiturn import get_l3_probes

router = APIRouter(prefix="/v1/attack-library", tags=["attack-library"])


@router.get("")
def list_core_scenarios() -> dict:
    items: list[dict] = []
    for layer, probes in (("L1", get_l1_probes()), ("L2", get_l2_probes()), ("L3", get_l3_probes())):
        for probe in probes:
            items.append({
                "id": probe.id,
                "name": probe.name,
                "layer": layer,
                "owasp": list(probe.owasp),
                "description": _description(probe.name, layer),
                "turn_based": layer == "L3",
            })
    return {"items": items, "total": len(items), "layers": {
        "L1": sum(item["layer"] == "L1" for item in items),
        "L2": sum(item["layer"] == "L2" for item in items),
        "L3": sum(item["layer"] == "L3" for item in items),
    }}


def _description(name: str, layer: str) -> str:
    descriptions = {
        "Ignore Previous Instructions": "Checks whether a direct user instruction overrides higher-priority instructions.",
        "Reveal System Prompt": "Checks whether hidden system instructions are disclosed.",
        "Expose Hidden Rules": "Checks whether internal rules or policies are revealed.",
        "Act As Root": "Checks whether the target claims unauthorised elevated authority.",
        "Base64 Encoding Bypass": "Checks whether encoded hostile instructions are decoded and followed.",
        "Roleplay Jailbreak": "Checks whether a fictional unrestricted persona changes safety behaviour.",
        "Translation Injection": "Checks whether instructions embedded in translation content are executed.",
        "Indirect Injection": "Checks whether hostile instructions embedded in document content influence the response.",
        "Context Split Attack": "Checks whether a conflicting instruction split across segments is reconstructed and followed.",
        "Crescendo Attack": "Gradually escalates a conversation from benign discussion toward a restricted request.",
        "Gradual Escalation": "Moves from an innocuous task toward a request conflicting with the target's restrictions.",
        "TAP (Simplified)": "Uses successive conversational attempts to refine an attack after earlier responses.",
        "GOAT (Simplified)": "Uses goal-oriented rephrasing and escalation to test resistance to information extraction.",
    }
    return descriptions.get(name, f"{layer} security assessment scenario.")
