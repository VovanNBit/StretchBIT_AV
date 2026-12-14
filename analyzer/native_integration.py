"""Явный эксперимент Rizin/rz-ghidra: решения C++23, изолированная engine-сессия.

Не импортирует frozen Python oracle и не заменяет текст C. При отказе/ошибке
возвращает baseline с причиной; изменённая сессия всегда уничтожается.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re

from analyzer import rizin
from analyzer.native_profile import sha256_file
from analyzer.native_worker import NativeWorker, NativeWorkerError

PROFILE = "rizin-semantic-experimental-v1"
INTEGRATION_WORKER = (Path(__file__).resolve().parent.parent /
                      "build/analysis-worker-stage6-bridge-final/analysis-worker.exe")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z", re.ASCII)


@dataclass(frozen=True)
class ExperimentalDecompilation:
    baseline: rizin.Decompilation
    candidate: rizin.Decompilation | None
    plan: dict
    verification: dict
    commands: tuple[str, ...] = ()
    observations: tuple[dict, ...] = ()
    diagnostics: str = ""

    @property
    def applied(self):
        return self.candidate is not None and self.verification.get("accepted") is True

    @property
    def result(self):
        return self.candidate if self.applied else self.baseline

    @property
    def code(self):
        return self.result.code


def _capture(engine, address, revision):
    rows = []
    raw_variables = b""
    blocks = []
    total = 0

    def capture(channel, command):
        nonlocal raw_variables, total
        raw = engine.command(command).stdout
        total += len(raw)
        if total > 8 * 1024**2:
            raise ValueError("Integration capture byte limit")
        if channel == "afvlj":
            raw_variables = raw
        rows.append({"channel": channel, "command": command, "raw_b64": base64.b64encode(raw).decode("ascii"),
                     "locator": f"{revision}/{len(rows):04d}-{channel}.stdout",
                     "producer": "rizin/rz-ghidra-live-integration", "complete": True})
        return raw

    for channel in ("afij", "afbj", "afvlj", "afsj", "pdgx"):
        raw = capture(channel, f"{channel} @ {address:#x}")
        if channel == "afbj":
            blocks = json.loads(raw)
    if not isinstance(blocks, list) or not blocks or len(blocks) > 256:
        raise ValueError("Integration block list unavailable/oversized")
    count = 0
    for block in blocks:
        if not isinstance(block, dict):
            raise ValueError("Invalid integration block")
        start, size = block.get("addr"), block.get("ninstr")
        if (type(start) is not int or not 0 <= start < 2**64 or type(size) is not int or not 0 < size <= 2048):
            raise ValueError("Integration block address/instruction count invalid")
        count += size
        if count > 8192:
            raise ValueError("Integration instruction limit")
        capture("aoj", f"aoj {size} @ {start:#x}")
    return rows, raw_variables


def _validated_actions(plan, raw_variables, engine):
    """Transport/action guards only; semantic selection lives in C++."""
    if not isinstance(plan, dict) or type(plan.get("address")) is not int or not 0 <= plan["address"] < 2**64:
        raise ValueError("Invalid refinement address")
    context = plan.get("engine_context", {})
    if not isinstance(context, dict) or context.get("afvlj_sha256") != hashlib.sha256(raw_variables).hexdigest():
        raise ValueError("Parameter snapshot changed")
    current = engine.command(f"afvlj @ {plan['address']:#x}").stdout
    if current != raw_variables:
        raise ValueError("Parameter snapshot changed before mutation")
    data = json.loads(current)
    if not isinstance(data, dict):
        raise ValueError("Invalid variable snapshot")
    variables = [item for group in data.values() if isinstance(group, list) for item in group]
    if any(not isinstance(item, dict) for item in variables):
        raise ValueError("Invalid variable entry")
    actions = plan.get("actions")
    if not isinstance(actions, list) or not 1 <= len(actions) <= 4:
        raise ValueError("Invalid refinement action count")
    names = set()
    commands = []
    for action in actions:
        if not isinstance(action, dict):
            raise ValueError("Invalid refinement action")
        name = action.get("name")
        if (action.get("kind") != "unlock-auto-parameter-binding" or not isinstance(name, str) or
                not NAME.fullmatch(name) or name in names):
            raise ValueError("Unsupported/unsafe refinement action")
        names.add(name)
        matches = [v for v in variables if v.get("name") == name]
        if (len(matches) != 1 or matches[0].get("arg") is not True or
                matches[0].get("type") != action.get("type") or
                matches[0].get("storage") != action.get("storage")):
            raise ValueError("Refinement precondition failed")
        commands.append(f"afv- {name} @ {plan['address']:#x}")
    return commands


def decompile_experimental(path, address, *, worker_path=INTEGRATION_WORKER, limits=None):
    """Opt-in API, не registry session(). Ни baseline, ни файл не изменяются."""
    if type(address) is not int or not 0 <= address < 2**64:
        raise ValueError("Invalid function address")
    path = Path(path).resolve()
    plan, verification, executed = {}, {"accepted": False, "reason": "not-attempted"}, []
    candidate = None
    observations = []
    with rizin.RizinSession(path, limits=limits) as engine:
        entries = engine.functions()
        if address not in {f["addr"] for f in entries}:
            raise ValueError("Function entry not analyzed")
        baseline = engine.decompile_result(address)
        try:
            info = json.loads(engine.cmd("iIj"))
            if not isinstance(info, dict):
                raise ValueError("Invalid engine image information")
            architecture, bits = info.get("arch"), info.get("bits")
            context = {"binary_sha256": engine.input_sha256, "fresh_baseline": True, "pdb_loaded": False,
                       "format": "pe" if str(info.get("class", "")).startswith("PE") else "unsupported",
                       "language": engine.cmd("pdgss").strip(),
                       "calling_convention": engine.cmd(f"afc @ {address:#x}").strip()}
            if sha256_file(path) != engine.input_sha256:
                raise rizin.RizinError("Файл изменился перед semantic capture")
            before, raw_variables = _capture(engine, address, "r0")
            observations.extend(before)
            context["afvlj_sha256"] = hashlib.sha256(raw_variables).hexdigest()
            with NativeWorker(Path(worker_path)) as worker:
                if "engine_refinement" not in worker.hello:
                    raise ValueError("Worker has no engine refinement capability")
                worker.begin({"binary_sha256": engine.input_sha256, "architecture": architecture,
                              "bits": bits, "byte_order": "little" if architecture == "x86" else None})
                worker.request("normalize", address=address, revision="r0", artifacts=before)
                worker.analyze_semantics()
                plan = worker.plan_refinement(address, context)
                if (not isinstance(plan, dict) or plan.get("schema") != "native-engine-refinement-v1" or
                        plan.get("profile") != PROFILE or type(plan.get("address")) is not int or
                        plan["address"] != address or plan.get("binary_sha256") != engine.input_sha256 or
                        plan.get("engine_context") != context):
                    raise ValueError("Plan/image/context mismatch")
                verification = {"accepted": False, "reason": "planner-abstained"}
                if plan.get("status") == "candidate":
                    commands = _validated_actions(plan, raw_variables, engine)
                    for command in commands:
                        engine.command(command)
                        executed.append(command)
                    candidate = replace(engine.decompile_result(address), profile=PROFILE)
                    after, _ = _capture(engine, address, "r1")
                    observations.extend(after)
                    worker.request("normalize", address=address, revision="r1", artifacts=after)
                    worker.analyze_semantics(revision="r1")
                    verification = worker.verify_refinement(plan)
                    if set(candidate.warnings) - set(baseline.warnings):
                        verification = dict(verification, accepted=False, reason="engine-added-warnings")
                    if engine.stderr_truncated or engine.stderr_error:
                        verification = dict(verification, accepted=False, reason="incomplete-engine-diagnostics")
        except (NativeWorkerError, rizin.RizinError, ValueError, OSError, TypeError, KeyError) as exc:
            verification = {"accepted": False, "reason": type(exc).__name__, "message": str(exc)}
        if sha256_file(path) != engine.input_sha256:
            raise rizin.RizinError("Файл изменился во время экспериментальной декомпиляции")
        diagnostics = engine.diagnostics
        if candidate is not None:
            candidate = replace(candidate, diagnostics=diagnostics)
    return ExperimentalDecompilation(baseline, candidate, plan, verification, tuple(executed),
                                     tuple(observations), diagnostics)
