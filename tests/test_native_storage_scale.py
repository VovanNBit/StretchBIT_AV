"""Независимая проверка synthetic oracle; большие storage trials не входят в pytest."""
import hashlib
import json

import pytest

from analyzer.native_model import Evidence, ImageContext, ObservationModel, canonical, unknown
from analyzer.native_worker import NativeWorker
from dev_tools.experiments.native_storage_scale import oracle


@pytest.mark.parametrize("count", [1, 32, 97, 128])
def test_synthetic_fact_fingerprint_matches_unchanged_python_model(count):
    model = ObservationModel(ImageContext("a" * 64, "x86", 64, "little"))
    subjects = [model.entity("function", "image", {"scale_group": n}) for n in range((count + 63) // 64)]
    source = model.source("scale", hashlib.sha256(b"scale-storage-v1").hexdigest(),
                          locator="experiment", command="synthetic-only", producer="native-storage-v1")

    def observe(n, value, revision):
        model.observe(subjects[n // 64], "slot" + str(n % 64), value, Evidence(source, f"/facts/{n}"),
                      confidence="unknown" if isinstance(value, dict) else "reported",
                      basis=("scale-input",), revision=revision)

    for n in range(count):
        observe(n, n if n % 11 else unknown("synthetic unknown retained"), "r0")
        if n % 97 == 0:
            observe(n, n + 1, "r0")
    for n in range(0, count, 8):
        value = n if n % 11 else unknown("synthetic unknown retained")
        observe(n, value if n % 16 else n + 2, "r1")
    model.validate()
    digest = hashlib.sha256()
    for fact in model.to_dict()["facts"]:
        digest.update((canonical(fact) + "\n").encode())
    assert oracle(count) == digest.hexdigest()


def test_experimental_storage_binary_is_rejected_before_launch(tmp_path):
    executable = tmp_path / "experiment.exe"
    executable.write_bytes(b"not executable")
    executable.with_name("build.json").write_text(json.dumps({"storage_experiment": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="не является IPC"):
        NativeWorker(executable)
