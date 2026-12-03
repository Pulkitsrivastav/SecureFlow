from fastapi.testclient import TestClient

from agentarmor.api import app as app_module
from agentarmor.api.routes import targets
from agentarmor.db.session import TargetRepository


def test_target_create_edit_select_and_delete_persists(tmp_path, monkeypatch):
    database = tmp_path / "targets.db"
    repository = TargetRepository(f"sqlite:///{database.as_posix()}")
    monkeypatch.setattr(targets, "_repo", repository)

    with TestClient(app_module.app) as client:
        created = client.post(
            "/v1/targets",
            json={"name": "Local Qwen", "type": "local", "configuration": {"model": "qwen2.5:1.5b", "local_backend": "ollama"}},
        )
        assert created.status_code == 200, created.text
        target = created.json()
        target_id = target["id"]
        assert target["config"]["model"] == "qwen2.5:1.5b"

        listed = client.get("/v1/targets")
        assert listed.status_code == 200
        assert any(item["id"] == target_id for item in listed.json()["items"])

        updated = client.put(
            f"/v1/targets/{target_id}",
            json={"name": "Renamed Qwen", "type": "local", "configuration": {"model": "qwen2.5-coder:7b", "local_backend": "ollama"}},
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["id"] == target_id
        assert updated.json()["name"] == "Renamed Qwen"
        assert updated.json()["config"]["model"] == "qwen2.5-coder:7b"
        assert client.get("/v1/targets").json()["items"][0]["name"] == "Renamed Qwen"

        assert client.put(
            "/v1/targets/not-a-uuid",
            json={"name": "Invalid", "type": "local", "configuration": {"model": "x"}},
        ).status_code == 400
        assert client.delete(f"/v1/targets/{target_id}").json() == {"deleted": True, "id": target_id}
        assert all(item["id"] != target_id for item in client.get("/v1/targets").json()["items"])

    restarted_repository = TargetRepository(f"sqlite:///{database.as_posix()}")
    restarted_repository.ensure_schema()
    assert restarted_repository.get_target(target_id) is None
