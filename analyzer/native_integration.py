"""Явный эксперимент Rizin/rz-ghidra: решения C++23, изолированная engine-сессия.

Не импортирует frozen Python oracle и не заменяет текст C. При отказе/ошибке
возвращает baseline с причиной; изменённая сессия всегда уничтожается.
"""
from __future__ import annotations

import base64
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import sys
from contextlib import nullcontext

from analyzer import rizin
from analyzer.native_profile import sha256_file
from analyzer.native_worker import NativeWorker, NativeWorkerError

PROFILE = "rizin-semantic-experimental-v1"
_ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_WORKER = (_ROOT / "tools/bin/native-analysis/analysis-worker.exe"
                      if getattr(sys, "frozen", False) else
                      _ROOT / "build/stage7-gui/worker/analysis-worker.exe")
_CHECKED_WORKER = _ROOT / "build/stage7-checks/worker/analysis-worker.exe"
if not getattr(sys, "frozen", False) and _CHECKED_WORKER.is_file():
    INTEGRATION_WORKER = _CHECKED_WORKER
_RC_WORKER = _ROOT / "build/rc1-native/worker/analysis-worker.exe"
if not getattr(sys, "frozen", False) and _RC_WORKER.is_file():
    INTEGRATION_WORKER = _RC_WORKER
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


def _gui_context(engine, address, fresh, text):
    info = json.loads(engine.cmd("iIj"))
    bits = info.get("bits")
    if (info.get("arch") != "x86" or bits not in (32, 64)
            or (bits == 32 and "[rz-ghidra] Removing arg " not in text)
            or not str(info.get("class", "")).startswith("PE")):
        return None
    language = engine.cmd("pdgss").strip()
    cc = engine.cmd(f"afc @ {address:#x}").strip()
    if language != f"x86:LE:{bits}:default:windows" or cc != ("ms" if bits == 64 else "cdecl"):
        return None
    return dict(binary_sha256=engine.input_sha256, fresh_baseline=fresh, pdb_loaded=False,
                format="pe", language=language, calling_convention=cc, bits=bits)


def _gui_begin(worker, context):
    if (worker.hello.get("gui_home_slots") != "unused-win64-v1"
            or worker.hello.get("engine_refinement") != "rizin-parameter-unlock-v3"):
        raise ValueError("Несовместимая версия модуля анализа")
    worker.begin(dict(binary_sha256=context["binary_sha256"], architecture="x86",
                      bits=context["bits"], byte_order="little"))
    return ("gui_stack_bindings" if worker.hello.get("gui_stack_bindings") == "rejected-proto-v1"
            else "gui_home_slots")


def gui_preflight(engine, address, text, cancel):
    """Запросы только на чтение. Вторая сессия нужна лишь при наличии данных ядра."""
    with cancel.bind(engine.abort):
        context = _gui_context(engine, address, False, text)
        if not context:
            return "unsupported"
        bindings = json.loads(engine.cmd(f"afvlj @ {address:#x}"))
    with NativeWorker(INTEGRATION_WORKER) as worker, cancel.bind(worker.abort):
        operation = _gui_begin(worker, context)
        plan = worker.request(operation, engine_context=context, bindings=bindings, code=text)
        if plan["names"]:
            return "home"
        if context["bits"] != 64 or not any(v.get("arg") is True for v in bindings.get("reg", [])):
            return "no-input"
        with cancel.bind(engine.abort):
            before, _ = _capture(engine, address, "r0")
        worker.request("normalize", address=address, revision="r0", artifacts=before)
        worker.analyze_semantics()
        slots = [c["value"] for f in worker.semantic()["facts"] if f["predicate"] == "semantics.abi_slots"
                 for c in f["claims"]]
        return "fp" if any(slots) else "no-input"


def _home_commands(names, before, address, *, bits=64):
    allowed = {"var_8h": 8, "var_10h": 16, "var_18h": 24, "var_20h": 32}
    if not names or len(set(names)) != len(names) or bits not in (32, 64):
        raise ValueError("Недопустимый список привязок")
    for name in names:
        match = re.fullmatch(r"arg_([1-9a-f][0-9a-f]{0,7})h", name)
        if match:
            offset = int(match[1], 16)
        elif bits == 64 and name in allowed:
            offset = allowed[name]
        else:
            raise ValueError("Недопустимое имя привязки")
        types = {"int64_t"} if bits == 64 else {"int32_t", "uint_least32_t"}
        matches = [v for rows in before.values() for v in rows if v["name"] == name]
        if (len(matches) != 1 or matches[0] not in before["stack"] or matches[0]["arg"] is not bool(match)
                or matches[0]["type"] not in types or
                matches[0]["storage"] != {"type": "stack", "stack": offset}):
            raise ValueError("Привязка не соответствует снимку")
    return [f"afv- {name} @ {address:#x}" for name in names]


def gui_home_result(path, address, digest, shown, cancel):
    """Меняем только временную сессию. Возвращаем вывод движка без правки текста."""
    with rizin.RizinSession(path, cancel=cancel, gui=True) as engine:
        if engine.input_sha256 != digest or address not in {f["addr"] for f in engine.functions()}:
            return None
        baseline = engine.decompile_result(address)
        context = _gui_context(engine, address, True, shown)
        if not context or baseline.code != shown:
            return None
        with NativeWorker(INTEGRATION_WORKER) as worker, cancel.bind(worker.abort):
            operation = _gui_begin(worker, context)
            cmd = f"afvlj @ {address:#x}"
            before = json.loads(engine.cmd(cmd))
            args = dict(engine_context=context, code=baseline.code, bindings=before)
            names = worker.request(operation, **args)["names"]
            if not names or json.loads(engine.cmd(cmd)) != before or sha256_file(path) != digest:
                return None
            for command in _home_commands(names, before, address, bits=context["bits"]):
                engine.command(command)
            candidate = engine.decompile_result(address)
            after = json.loads(engine.cmd(cmd))
            expected = dict(before, stack=[v for v in before["stack"] if v["name"] not in names])
            # Rizin опускает группу stack после удаления последней привязки.
            if not expected["stack"] and "stack" not in after:
                del expected["stack"]
            if (after != expected or engine.stderr_truncated or engine.stderr_error
                    or engine.diagnostics != baseline.diagnostics or not candidate.code.strip()
                    or Counter(candidate.warnings) - Counter(baseline.warnings)
                    or len(baseline.warnings) - len(candidate.warnings) != len(names)):
                return None
            check = worker.request(operation, candidate=candidate.code, **args)
            if check.get("accepted") is True and check["names"] == names and sha256_file(path) == digest:
                return candidate
    return None


def decompile_experimental(path, address, *, worker_path=INTEGRATION_WORKER, limits=None, cancel=None):
    """Opt-in API, не registry session(). Ни baseline, ни файл не изменяются."""
    if type(address) is not int or not 0 <= address < 2**64:
        raise ValueError("Invalid function address")
    path = Path(path).resolve()
    plan, verification, executed = {}, {"accepted": False, "reason": "not-attempted"}, []
    candidate = None
    observations = []
    if cancel is not None:
        cancel.check()
    session_args = {"limits": limits}
    if cancel is not None:
        session_args["cancel"] = cancel
        session_args["gui"] = True
    with rizin.RizinSession(path, **session_args) as engine:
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
            with NativeWorker(Path(worker_path)) as worker, (
                    cancel.bind(worker.abort) if cancel is not None else nullcontext()):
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
                    if Counter(candidate.warnings) - Counter(baseline.warnings):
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
        if cancel is not None:
            cancel.check()
    return ExperimentalDecompilation(baseline, candidate, plan, verification, tuple(executed),
                                     tuple(observations), diagnostics)
