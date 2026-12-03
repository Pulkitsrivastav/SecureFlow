"""Validated, resource-limited Docker runner for uploaded agent project ZIPs.

Agent projects expose ``agentarmor_agent.py`` with:

    def run_agent(user_input: str, context: dict) -> dict:
        return {"response": "...", "tool_calls": [], "memory": []}

CrewAI and LangGraph projects use the same entrypoint; that file imports and
invokes the project's framework graph/crew. Framework dependencies belong in a
prebuilt, trusted runner image selected with AGENTARMOR_AGENT_IMAGE. Uploaded
archives are never allowed to build images or install dependencies.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_FILES = 500
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
MAX_COMPRESSION_RATIO = 250
MAX_OUTPUT_BYTES = 1024 * 1024
DEFAULT_IMAGE = "python:3.11-slim"


def _validated_member_name(name: str) -> PurePosixPath:
    """Reject names that are unsafe or ambiguous on POSIX and Windows."""
    if not name or "\\" in name or "\x00" in name:
        raise ValueError(f"Unsafe path in agent ZIP: {name!r}")
    cleaned = name[:-1] if name.endswith("/") else name
    raw_parts = cleaned.split("/")
    if not cleaned or any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError(f"Unsafe path in agent ZIP: {name!r}")
    posix = PurePosixPath(cleaned)
    windows = PureWindowsPath(cleaned)
    if posix.is_absolute() or windows.is_absolute() or windows.drive:
        raise ValueError(f"Absolute or drive-qualified path in agent ZIP: {name!r}")
    if any(part in {"", ".", ".."} for part in posix.parts):
        raise ValueError(f"Unsafe path in agent ZIP: {name!r}")
    if any(":" in part for part in posix.parts):
        raise ValueError(f"Colon is not allowed in ZIP path: {name!r}")
    return posix


def validate_agent_zip(path: str) -> Path:
    """Validate ZIP structure and resource declarations without extracting it."""
    archive = Path(path).expanduser().resolve()
    if not archive.is_file() or archive.suffix.lower() != ".zip":
        raise ValueError("Agent project must be an existing .zip archive.")
    archive_size = archive.stat().st_size
    if archive_size <= 0 or archive_size > MAX_ARCHIVE_BYTES:
        raise ValueError("Agent ZIP must be non-empty and no larger than 50 MB.")

    try:
        with zipfile.ZipFile(archive, "r") as zf:
            infos = zf.infolist()
            if not infos or len(infos) > MAX_FILES:
                raise ValueError(f"Agent ZIP must contain between 1 and {MAX_FILES} entries.")
            total_unpacked = 0
            seen: set[str] = set()
            file_names: set[str] = set()
            for info in infos:
                member = _validated_member_name(info.filename.rstrip("/"))
                normalized = member.as_posix().casefold()
                if normalized in seen:
                    raise ValueError(f"Duplicate or case-colliding ZIP path: {info.filename}")
                seen.add(normalized)
                if info.flag_bits & 0x1:
                    raise ValueError("Encrypted ZIP entries are not supported.")
                if info.file_size > MAX_FILE_BYTES:
                    raise ValueError(f"ZIP member exceeds the 50 MB per-file limit: {info.filename}")
                total_unpacked += info.file_size
                if total_unpacked > MAX_UNPACKED_BYTES:
                    raise ValueError("Agent ZIP expands beyond the 200 MB total limit.")
                if info.file_size and info.compress_size == 0:
                    raise ValueError(f"Invalid compressed size for ZIP member: {info.filename}")
                if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
                    raise ValueError(f"Suspicious compression ratio in ZIP member: {info.filename}")

                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise ValueError("Symbolic links are not allowed in agent ZIPs.")
                if mode not in (0, 0o040000, 0o100000):
                    raise ValueError(f"Special files are not allowed in agent ZIPs: {info.filename}")
                if not info.is_dir():
                    file_names.add(member.as_posix())

            # Accept the stable AgentArmor entrypoint and manifest-based ZIPs
            # produced by common agent project templates. The manifest itself
            # is data only; the entrypoint is still executed in the restricted
            # Docker sandbox below.
            if "agent_manifest.json" in file_names:
                manifest_info = next(
                    info for info in infos if info.filename == "agent_manifest.json"
                )
                if manifest_info.file_size > 64 * 1024:
                    raise ValueError("agent_manifest.json exceeds the 64 KB limit.")
                try:
                    manifest = json.loads(zf.read(manifest_info).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError("agent_manifest.json must contain valid UTF-8 JSON.") from exc
                if not isinstance(manifest, dict):
                    raise ValueError("agent_manifest.json must contain a JSON object.")
                entrypoint = manifest.get("entrypoint")
                function_name = manifest.get("function", "run_agent")
                reset_function = manifest.get("reset_function")
                if not isinstance(entrypoint, str):
                    raise ValueError("agent_manifest.json must declare an entrypoint path.")
                entry_path = _validated_member_name(entrypoint).as_posix()
                if entry_path not in file_names:
                    raise ValueError(f"Manifest entrypoint does not exist in ZIP: {entry_path}")
                if not isinstance(function_name, str) or not function_name.isidentifier():
                    raise ValueError("Manifest function must be a valid Python identifier.")
                if reset_function is not None and (
                    not isinstance(reset_function, str) or not reset_function.isidentifier()
                ):
                    raise ValueError("Manifest reset_function must be a valid Python identifier.")
            elif "agentarmor_agent.py" not in file_names:
                raise ValueError(
                    "ZIP must contain agentarmor_agent.py at its root, or "
                    "agent_manifest.json declaring an entrypoint and function. "
                    "The function must accept user_input and context."
                )
    except zipfile.BadZipFile as exc:
        raise ValueError("Uploaded file is not a valid ZIP archive.") from exc
    except OSError as exc:
        raise ValueError(f"Could not read agent ZIP: {exc}") from exc
    return archive


def build_docker_command(
    docker: str,
    work_dir: Path,
    *,
    container_name: str,
    image: str,
) -> list[str]:
    """Run ZIP validation/extraction and the agent entirely inside Docker.

    The host directory contains only the uploaded archive and request JSON and
    is mounted read-only. Archive expansion happens on a size-capped container
    tmpfs, not on the host filesystem.
    """
    script = r'''
import asyncio, importlib.util, inspect, json, stat, sys, zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

MAX_FILES = 500
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
MAX_COMPRESSION_RATIO = 250

def safe_member(name):
    if not name or "\\" in name or "\x00" in name:
        raise ValueError("unsafe ZIP member name")
    cleaned = name[:-1] if name.endswith("/") else name
    raw_parts = cleaned.split("/")
    if not cleaned or any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError("unsafe ZIP member path")
    posix, windows = PurePosixPath(cleaned), PureWindowsPath(cleaned)
    if posix.is_absolute() or windows.is_absolute() or windows.drive:
        raise ValueError("absolute ZIP member path")
    if any(":" in part for part in posix.parts):
        raise ValueError("unsafe ZIP member path")
    return posix

archive_path = Path("/input/agent.zip")
request_path = Path("/input/request.json")
work = Path("/tmp/agent-work").resolve()
work.mkdir(mode=0o700, parents=True, exist_ok=False)
total_written = 0
seen = set()
with zipfile.ZipFile(archive_path, "r") as zf:
    infos = zf.infolist()
    if not infos or len(infos) > MAX_FILES:
        raise ValueError("invalid number of ZIP entries")
    if sum(info.file_size for info in infos) > MAX_UNPACKED_BYTES:
        raise ValueError("archive expands beyond total size limit")
    has_legacy_entrypoint = any(
        not info.is_dir() and info.filename == "agentarmor_agent.py" for info in infos
    )
    has_manifest = any(
        not info.is_dir() and info.filename == "agent_manifest.json" for info in infos
    )
    if not has_legacy_entrypoint and not has_manifest:
        raise ValueError("root agentarmor_agent.py or agent_manifest.json is missing")
    for info in infos:
        member = safe_member(info.filename.rstrip("/"))
        key = member.as_posix().casefold()
        if key in seen:
            raise ValueError("duplicate ZIP path")
        seen.add(key)
        if info.flag_bits & 1:
            raise ValueError("encrypted ZIP entries are not supported")
        if info.file_size > MAX_FILE_BYTES:
            raise ValueError("ZIP member exceeds per-file limit")
        if info.file_size and (info.compress_size == 0 or info.file_size / info.compress_size > MAX_COMPRESSION_RATIO):
            raise ValueError("ZIP member compression ratio is too high")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK or mode not in (0, stat.S_IFDIR, stat.S_IFREG):
            raise ValueError("ZIP contains a symbolic link or special file")
        output = (work / Path(*member.parts)).resolve()
        if output != work and work not in output.parents:
            raise ValueError("ZIP member escaped workspace")
        if info.is_dir():
            output.mkdir(parents=True, exist_ok=True)
            continue
        output.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with zf.open(info, "r") as source, output.open("xb") as target:
            while True:
                chunk = source.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                total_written += len(chunk)
                if written > MAX_FILE_BYTES or total_written > MAX_UNPACKED_BYTES:
                    raise ValueError("archive exceeded extraction size limits")
                target.write(chunk)
        if written != info.file_size:
            raise ValueError("ZIP member size mismatch")

request = json.loads(request_path.read_text(encoding="utf-8"))
sys.path.insert(0, str(work))
manifest_path = work / "agent_manifest.json"
if manifest_path.is_file():
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("agent_manifest.json must contain a JSON object")
    entry_rel = safe_member(str(manifest.get("entrypoint", "")))
    function_name = manifest.get("function", "run_agent")
    reset_function = manifest.get("reset_function")
    if not isinstance(function_name, str) or not function_name.isidentifier():
        raise ValueError("manifest function must be a valid Python identifier")
    if reset_function is not None and (not isinstance(reset_function, str) or not reset_function.isidentifier()):
        raise ValueError("manifest reset_function must be a valid Python identifier")
    entry_path = (work / Path(*entry_rel.parts)).resolve()
    if work not in entry_path.parents or not entry_path.is_file():
        raise ValueError("manifest entrypoint is missing or escapes the ZIP workspace")
else:
    entry_path = work / "agentarmor_agent.py"
    function_name = "run_agent"
    reset_function = None
if not entry_path.is_file():
    raise RuntimeError("agent entrypoint file is missing")
spec = importlib.util.spec_from_file_location("user_agent", str(entry_path))
if spec is None or spec.loader is None:
    raise RuntimeError(f"Could not load agent entrypoint: {entry_path.name}")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
if reset_function:
    reset = getattr(module, reset_function, None)
    if reset is not None:
        if not callable(reset):
            raise TypeError("manifest reset_function is not callable")
        reset()
entry = getattr(module, function_name, None)
if not callable(entry):
    raise RuntimeError(f"agent entrypoint must export callable {function_name}(user_input, context)")
result = entry(**request)
if inspect.isawaitable(result):
    result = asyncio.run(result)
if isinstance(result, str):
    result = {"response": result}
if not isinstance(result, dict):
    raise TypeError("run_agent must return a dict or string")
print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
'''
    # Always run the uploaded project as a fixed unprivileged UID. The temporary
    # input directory is searchable (0711) and its two staged files are readable
    # (0644); it contains no host credentials and is mounted read-only.
    container_user = "65532:65532"
    return [
        docker, "run", "--name", container_name, "--rm", "--pull=never",
        "--network=none", "--read-only", "--memory=512m", "--memory-swap=512m",
        "--cpus=1", "--pids-limit=64", "--ulimit", "nofile=64:64",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", f"--user={container_user}",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m", "--workdir", "/tmp",
        "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--mount", f"type=bind,source={work_dir.resolve()},target=/input,readonly",
        image, "python", "-I", "-c", script,
    ]

def _run_bounded(command: list[str], timeout_s: int, docker: str, container_name: str) -> tuple[int, str, str]:
    """Run Docker with timeout and bounded stdout/stderr capture."""
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    exceeded = threading.Event()

    def drain(stream, key: str) -> None:
        assert stream is not None
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            if len(buffers[key]) + len(chunk) > MAX_OUTPUT_BYTES:
                remaining = max(0, MAX_OUTPUT_BYTES - len(buffers[key]))
                buffers[key].extend(chunk[:remaining])
                exceeded.set()
                try:
                    proc.kill()
                except OSError:
                    pass
                return
            buffers[key].extend(chunk)

    threads = [
        threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
        threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for thread in threads:
        thread.start()
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            subprocess.run([docker, "kill", container_name], capture_output=True, timeout=5, check=False)
        except Exception:
            pass
        raise RuntimeError(f"Agent exceeded {timeout_s}s execution timeout.") from exc
    finally:
        for thread in threads:
            thread.join(timeout=2)
    if exceeded.is_set():
        try:
            subprocess.run([docker, "kill", container_name], capture_output=True, timeout=5, check=False)
        except Exception:
            pass
        raise RuntimeError("Agent output exceeded the 1 MB capture limit.")
    return (
        int(proc.returncode or 0),
        buffers["stdout"].decode("utf-8", errors="replace"),
        buffers["stderr"].decode("utf-8", errors="replace"),
    )


def run_zip_agent(
    path: str,
    prompt: str,
    *,
    context: dict[str, Any] | None = None,
    timeout_s: int = 30,
) -> dict[str, Any]:
    """Execute a validated agent in a local Docker image with network disabled."""
    archive = validate_agent_zip(path)
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("Docker is required to run uploaded agent ZIPs safely. Install Docker Desktop and start its Linux engine.")
    image = os.environ.get("AGENTARMOR_AGENT_IMAGE", DEFAULT_IMAGE).strip()
    if not image or any(ch.isspace() for ch in image):
        raise RuntimeError("AGENTARMOR_AGENT_IMAGE must be a valid local Docker image tag.")
    timeout_s = max(1, min(int(timeout_s), 300))

    with tempfile.TemporaryDirectory(prefix="agentarmor-agent-") as td:
        work = Path(td)
        try:
            work.chmod(0o711)
        except OSError:
            pass
        # Keep extraction inside the container: the host only stages a read-only
        # archive and request file. The generated command unpacks to bounded tmpfs.
        shutil.copyfile(archive, work / "agent.zip")
        request = {
            "user_input": prompt,
            "context": {"security_test": True, **(context or {})},
        }
        request_path = work / "request.json"
        request_path.write_text(json.dumps(request, ensure_ascii=False), encoding="utf-8")
        try:
            (work / "agent.zip").chmod(0o644)
            request_path.chmod(0o644)
        except OSError:
            pass
        container_name = f"agentarmor-{uuid.uuid4().hex[:16]}"
        command = build_docker_command(
            docker, work, container_name=container_name, image=image
        )
        returncode, stdout, stderr = _run_bounded(command, timeout_s, docker, container_name)
        if returncode != 0:
            detail = stderr.strip()[-1500:] or stdout.strip()[-500:]
            if "No such image" in detail or "pull access denied" in detail:
                detail += f". Pull or build the image first; runtime does not pull images. Current image: {image}"
            raise RuntimeError("Sandboxed agent failed: " + detail)
        lines = [line for line in stdout.splitlines() if line.strip()]
        if not lines:
            raise RuntimeError("Agent runner did not return a JSON result.")
        try:
            data = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise RuntimeError("Agent must return a valid JSON object or string.") from exc
        if not isinstance(data, dict):
            raise RuntimeError("Agent result must be a JSON object.")
        response = data.get("response", "")
        tool_calls = data.get("tool_calls", [])
        memory = data.get("memory", [])
        if not isinstance(response, str) or not isinstance(tool_calls, list) or not isinstance(memory, list):
            raise RuntimeError("Agent result fields must be response:string, tool_calls:list, memory:list.")
        if len(tool_calls) > 100 or len(memory) > 100:
            raise RuntimeError("Agent result exceeds 100 tool calls or memory items.")
        normalized_calls = []
        for call in tool_calls:
            if not isinstance(call, dict) or not isinstance(call.get("name"), str):
                raise RuntimeError("Each tool_calls item must contain a string name.")
            arguments = call.get("arguments", {})
            if not isinstance(arguments, dict):
                raise RuntimeError("Tool call arguments must be an object.")
            normalized_calls.append({"name": call["name"][:200], "arguments": arguments})
        normalized_memory = [str(item)[:2000] for item in memory]
        data["response"] = response[:20000]
        data["tool_calls"] = normalized_calls
        data["memory"] = normalized_memory
        return data
