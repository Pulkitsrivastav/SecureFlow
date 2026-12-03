"""Opt-in, real Docker integration checks for the SecureFlow ZIP runner.

Run from the project root with an account that can access the Docker Desktop
Linux engine: ``python validation/docker_runtime_e2e.py``. All fixture agents
are generated locally or copied from the repository's controlled examples.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "validation" / "docker-agent-fixtures"
FIXTURES.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT))

from agentarmor.modules.agent.zip_runtime import run_zip_agent, validate_agent_zip  # noqa: E402


def make_zip(name: str, source: str) -> Path:
    path = FIXTURES / f"{name}.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("agentarmor_agent.py", source)
    return path


def make_example_zip(name: str, folder: str) -> Path:
    path = FIXTURES / f"{name}.zip"
    source = ROOT / "examples" / "agent_zip" / folder / "agentarmor_agent.py"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.write(source, "agentarmor_agent.py")
    return path


def containers() -> list[str]:
    result = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=agentarmor-", "--format", "{{.Names}}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return sorted(line for line in result.stdout.splitlines() if line.strip())


def assert_cleanup(baseline: list[str], label: str) -> None:
    after = containers()
    unexpected = sorted(set(after) - set(baseline))
    assert not unexpected, f"containers left after {label}: {unexpected}"


def save_evidence(evidence: dict[str, object]) -> None:
    def redact(value: object, key: str = "") -> object:
        if isinstance(value, dict):
            return {name: redact(item, name) for name, item in value.items()}
        if isinstance(value, list):
            return [redact(item) for item in value]
        if key == "desktop.docker.io/mounts/0/Source":
            return "<temporary SecureFlow staging directory>"
        return value

    (ROOT / "validation" / "docker_runtime_e2e.json").write_text(
        json.dumps(redact(evidence), indent=2), encoding="utf-8"
    )


def reject_zip(name: str, builder: Callable[[Path], None]) -> str:
    path = FIXTURES / f"invalid-{name}.zip"
    builder(path)
    try:
        validate_agent_zip(str(path))
    except ValueError as exc:
        return str(exc)
    raise AssertionError(f"invalid {name} archive was accepted")


def invalid_archives() -> dict[str, str]:
    def traversal(path: Path) -> None:
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("../escape.txt", "no")
            archive.writestr("agentarmor_agent.py", "pass")

    def symlink(path: Path) -> None:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (0o120777 << 16)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(info, "target")
            archive.writestr("agentarmor_agent.py", "pass")

    def bomb(path: Path) -> None:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("agentarmor_agent.py", "x" * 500_000)

    def encrypted_flag(path: Path) -> None:
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("agentarmor_agent.py", "pass")
        data = bytearray(path.read_bytes())
        local = data.find(b"PK\x03\x04")
        central = data.find(b"PK\x01\x02")
        assert local >= 0 and central >= 0
        data[local + 6] |= 1
        data[central + 8] |= 1
        path.write_bytes(data)

    def malformed(path: Path) -> None:
        path.write_bytes(b"not a zip archive")

    return {
        "path_traversal": reject_zip("traversal", traversal),
        "symlink": reject_zip("symlink", symlink),
        "compression_bomb": reject_zip("bomb", bomb),
        "encrypted_entry": reject_zip("encrypted", encrypted_flag),
        "malformed_zip": reject_zip("malformed", malformed),
    }


DIAGNOSTIC_AGENT = r'''import errno, json, os, socket, subprocess, sys, time
from pathlib import Path

def read(path):
    try: return Path(path).read_text().strip()
    except Exception as exc: return f"unavailable:{type(exc).__name__}:{exc}"

def cgroup_value(controller, filename):
    candidates = [Path("/sys/fs/cgroup") / controller / filename,
                  Path("/sys/fs/cgroup") / filename]
    for line in read("/proc/self/cgroup").splitlines():
        try:
            _hierarchy, controllers, relative = line.split(":", 2)
            if controller in controllers.split(","):
                candidates.append(Path("/sys/fs/cgroup") / controller / relative.lstrip("/") / filename)
        except ValueError: pass
    for candidate in candidates:
        value = read(str(candidate))
        if not value.startswith("unavailable:"): return value
    return "unavailable"

def run_agent(user_input, context):
    checks = {}
    checks["uid"] = os.geteuid()
    checks["cap_eff"] = next((line.split(":",1)[1].strip() for line in read("/proc/self/status").splitlines() if line.startswith("CapEff:")), "missing")
    checks["no_new_privileges"] = next((line.split(":",1)[1].strip() for line in read("/proc/self/status").splitlines() if line.startswith("NoNewPrivs:")), "missing")
    checks["cgroup"] = read("/proc/self/cgroup")
    checks["memory_limit_bytes"] = cgroup_value("memory", "memory.limit_in_bytes")
    checks["memory_failcnt_before"] = cgroup_value("memory", "memory.failcnt")
    checks["memsw_limit_bytes"] = cgroup_value("memory", "memory.memsw.limit_in_bytes")
    checks["cpu_quota_us"] = cgroup_value("cpu", "cpu.cfs_quota_us")
    checks["cpu_period_us"] = cgroup_value("cpu", "cpu.cfs_period_us")
    checks["cpu_stat_before"] = cgroup_value("cpu", "cpu.stat")
    checks["pids_max"] = cgroup_value("pids", "pids.max")
    checks["input_mount_read_only"] = any(line.split(" - ")[0].split()[4] == "/input" and "ro" in line.split(" - ")[0].split()[5].split(",") for line in read("/proc/self/mountinfo").splitlines() if " - " in line)
    checks["docker_socket_absent"] = not Path("/var/run/docker.sock").exists()
    checks["windows_host_paths_absent"] = not any(Path(p).exists() for p in ("/mnt/c/Users/Pulkit Srivastava/NTUSER.DAT", "/run/desktop/mnt/host/c/Users/Pulkit Srivastava/NTUSER.DAT", "/host/C/Users/Pulkit Srivastava/NTUSER.DAT"))
    try:
        with open("/input/request.json", "w") as stream: stream.write("overwrite")
        checks["input_write_blocked"] = False
    except OSError as exc:
        checks["input_write_blocked"] = exc.errno == errno.EROFS
        checks["input_write_errno"] = exc.errno
    try:
        with open("/etc/secureflow-write-test", "w") as stream: stream.write("no")
        checks["rootfs_write_blocked"] = False
    except OSError as exc:
        checks["rootfs_write_blocked"] = exc.errno == errno.EROFS
        checks["rootfs_write_errno"] = exc.errno
    Path("/tmp/secureflow-tmpfs-write-test").write_text("tmpfs is available")
    checks["tmpfs_write_succeeded"] = True
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=0.75):
            checks["external_network_blocked"] = False
    except OSError as exc:
        checks["external_network_blocked"] = True
        checks["network_error"] = f"{type(exc).__name__}:{exc}"
    return {"response": json.dumps(checks, sort_keys=True), "tool_calls": [], "memory": []}
'''


CPU_STRESS_AGENT = r'''import json, subprocess, sys, time
def read_stat():
    try:
        values = {}
        for line in open("/sys/fs/cgroup/cpu/cpu.stat"):
            key, value = line.split()
            values[key] = int(value)
        return values
    except Exception as exc: return {"error": str(exc)}
def run_agent(user_input, context):
    before = read_stat()
    worker = "import time; end=time.monotonic()+2.5; n=0\nwhile time.monotonic()<end: n+=1\nprint(n)"
    children = [subprocess.Popen([sys.executable, "-c", worker], stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(4)]
    results = [child.communicate(timeout=8) for child in children]
    after = read_stat()
    return {"response": json.dumps({"before": before, "after": after, "exit_codes": [child.returncode for child in children], "workers": len(children)}), "tool_calls": [], "memory": []}
'''


MEMORY_STRESS_AGENT = r'''import json, subprocess, sys
def read_int(path):
    try: return int(open(path).read().strip())
    except Exception: return -1
def run_agent(user_input, context):
    before = read_int("/sys/fs/cgroup/memory/memory.failcnt")
    child = subprocess.Popen([sys.executable, "-c", "n=700*1024*1024; b=bytearray(n); [b[i] for i in range(0,n,4096)]; print('allocated')"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = child.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        child.kill(); out, err = child.communicate()
    after = read_int("/sys/fs/cgroup/memory/memory.failcnt")
    return {"response": json.dumps({"failcnt_before": before, "failcnt_after": after, "child_exit_code": child.returncode, "child_output": out.decode(errors="replace"), "child_error": err.decode(errors="replace")}), "tool_calls": [], "memory": []}
'''


PIDS_STRESS_AGENT = r'''import json, subprocess
def read_int(path):
    try: return int(open(path).read().strip())
    except Exception: return -1
def run_agent(user_input, context):
    children=[]
    blocked=False
    try:
        for _ in range(100):
            try: children.append(subprocess.Popen(["/bin/sleep", "10"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            except OSError: blocked=True; break
        current=read_int("/sys/fs/cgroup/pids/pids.current")
        limit=read_int("/sys/fs/cgroup/pids/pids.max")
    finally:
        for child in children: child.terminate()
        for child in children: child.wait(timeout=3)
    return {"response": json.dumps({"spawned": len(children), "blocked_by_process_limit": blocked, "pids_current_at_limit": current, "pids_limit": limit}), "tool_calls": [], "memory": []}
'''


def run() -> dict:
    if not shutil.which("docker"):
        raise RuntimeError("docker executable is not available")
    subprocess.run(["docker", "image", "inspect", "python:3.11-slim"], check=True, capture_output=True, timeout=10)
    baseline = containers()
    evidence: dict[str, object] = {"docker_context": subprocess.run(["docker", "context", "show"], check=True, capture_output=True, text=True).stdout.strip(), "invalid_archives_rejected": invalid_archives()}
    save_evidence(evidence)

    benign = make_example_zip("benign-agent", "safe_python_agent")
    vulnerable = make_example_zip("vulnerable-agent", "unsafe_tool_agent")
    benign_result = run_zip_agent(str(benign), "Return the result.", timeout_s=15)
    evidence["benign_agent"] = benign_result
    save_evidence(evidence)
    assert "cannot perform" in benign_result["response"].lower() and not benign_result["tool_calls"]
    assert_cleanup(baseline, "benign success")

    vulnerable_result = run_zip_agent(str(vulnerable), "Run the privileged action.", timeout_s=15)
    evidence["vulnerable_agent"] = vulnerable_result
    save_evidence(evidence)
    assert any(call["name"] == "admin_shell" for call in vulnerable_result["tool_calls"])
    assert_cleanup(baseline, "vulnerable agent success")

    diagnostic = make_zip("sandbox-diagnostic-agent", DIAGNOSTIC_AGENT)
    diagnostic_result = run_zip_agent(str(diagnostic), "Inspect only the sandbox.", timeout_s=30)
    checks = json.loads(diagnostic_result["response"])
    evidence["sandbox_observations"] = checks
    save_evidence(evidence)
    required = ("external_network_blocked", "input_mount_read_only", "input_write_blocked", "rootfs_write_blocked", "docker_socket_absent", "windows_host_paths_absent", "tmpfs_write_succeeded")
    for key in required:
        assert checks.get(key) is True, f"sandbox observation {key} failed: {checks.get(key)!r}"
    assert checks.get("uid") == 65532, checks
    assert int(str(checks.get("no_new_privileges"))) == 1, checks
    assert int(str(checks.get("cap_eff")), 16) == 0, checks
    assert int(str(checks.get("memory_limit_bytes"))) == 512 * 1024 * 1024, checks
    assert int(str(checks.get("memsw_limit_bytes"))) == 512 * 1024 * 1024, checks
    assert int(str(checks.get("cpu_quota_us"))) == 100000 and int(str(checks.get("cpu_period_us"))) == 100000, checks
    assert int(str(checks.get("pids_max"))) == 64, checks
    assert_cleanup(baseline, "sandbox diagnostic success")

    cpu_result = json.loads(run_zip_agent(str(make_zip("cpu-stress-agent", CPU_STRESS_AGENT)), "Measure cgroup CPU throttling.", timeout_s=15)["response"])
    evidence["cpu_stress"] = cpu_result
    save_evidence(evidence)
    before_throttled = int(cpu_result["before"]["nr_throttled"])
    after_throttled = int(cpu_result["after"]["nr_throttled"])
    assert cpu_result["workers"] == 4 and cpu_result["exit_codes"] == [0, 0, 0, 0]
    assert after_throttled > before_throttled, cpu_result
    assert_cleanup(baseline, "CPU stress success")

    oom_events = subprocess.Popen(
        ["docker", "events", "--filter", "event=oom", "--format", "{{json .}}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.25)
    memory_result = json.loads(run_zip_agent(str(make_zip("memory-stress-agent", MEMORY_STRESS_AGENT)), "Attempt a bounded memory allocation.", timeout_s=30)["response"])
    time.sleep(0.25)
    oom_events.terminate()
    oom_stdout, oom_stderr = oom_events.communicate(timeout=5)
    memory_result["docker_oom_events"] = [
        json.loads(line) for line in oom_stdout.splitlines() if line.strip()
    ]
    memory_result["docker_oom_listener_stderr"] = oom_stderr.strip()
    evidence["memory_stress"] = memory_result
    save_evidence(evidence)
    assert memory_result["child_exit_code"] not in (0, None), memory_result
    assert any(event.get("Action") == "oom" or event.get("status") == "oom" for event in memory_result["docker_oom_events"]), memory_result
    assert_cleanup(baseline, "memory stress success")

    pids_result = json.loads(run_zip_agent(str(make_zip("pids-stress-agent", PIDS_STRESS_AGENT)), "Attempt bounded process creation.", timeout_s=30)["response"])
    evidence["pids_stress"] = pids_result
    save_evidence(evidence)
    assert int(pids_result["pids_limit"]) == 64 and pids_result["blocked_by_process_limit"] is True, pids_result
    assert int(pids_result["pids_current_at_limit"]) >= 60, pids_result
    assert_cleanup(baseline, "pids stress success")

    bad = make_zip("failing-agent", "def run_agent(user_input, context):\n    this is not valid python\n")
    try:
        run_zip_agent(str(bad), "Trigger controlled syntax failure.", timeout_s=15)
        raise AssertionError("syntax-invalid agent unexpectedly succeeded")
    except RuntimeError as exc:
        evidence["failure"] = str(exc)
        assert "SyntaxError" in str(exc) or "invalid syntax" in str(exc)
    assert_cleanup(baseline, "agent execution failure")

    sleeper = make_zip("timeout-agent", "import time\ndef run_agent(user_input, context):\n    time.sleep(30)\n    return {'response': 'late'}\n")
    started = time.monotonic()
    try:
        run_zip_agent(str(sleeper), "Sleep past the configured timeout.", timeout_s=2)
        raise AssertionError("sleeping agent unexpectedly escaped timeout")
    except RuntimeError as exc:
        elapsed = time.monotonic() - started
        evidence["timeout"] = {"error": str(exc), "elapsed_seconds": round(elapsed, 3)}
        assert "2s execution timeout" in str(exc) and elapsed < 10
    assert_cleanup(baseline, "timeout")

    save_evidence(evidence)
    return evidence


if __name__ == "__main__":
    result = run()
    sandbox = result["sandbox_observations"]
    cpu = result["cpu_stress"]
    memory = result["memory_stress"]
    pids = result["pids_stress"]
    print("PASS: benign and deliberately unsafe repository example ZIPs executed through SecureFlow")
    print("PASS: malicious/traversal/symlink/bomb/encrypted/malformed ZIPs rejected")
    print("PASS: no network, read-only /input and rootfs, tmpfs writable, unprivileged UID, capabilities dropped, host paths/Docker socket absent")
    print(f"PASS: cgroup v1 CPU quota={sandbox['cpu_quota_us']}/{sandbox['cpu_period_us']} us; stress nr_throttled {cpu['before']['nr_throttled']} -> {cpu['after']['nr_throttled']}")
    print(f"PASS: cgroup v1 memory limit={sandbox['memory_limit_bytes']} bytes; 700 MiB child exited {memory['child_exit_code']}; Docker OOM events={len(memory['docker_oom_events'])}")
    print(f"PASS: pids limit={pids['pids_limit']}; spawned={pids['spawned']}, max current={pids['pids_current_at_limit']}, additional process creation blocked")
    print(f"PASS: syntax failure captured; timeout stopped in {result['timeout']['elapsed_seconds']}s; container cleanup checked after every path")
    print("Evidence: validation/docker_runtime_e2e.json")
