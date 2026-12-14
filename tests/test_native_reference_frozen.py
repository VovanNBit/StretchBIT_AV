"""Python v1 — замороженный тестовый эталон, а не второе развиваемое ядро."""
import hashlib
from pathlib import Path

import pytest


@pytest.mark.parametrize(("name", "expected"), [
    ("model", "3e56136148c722c581495f84cc32ef8b9f21ccf81305204b7a490c71140425ca"),
    ("normalize", "6972223e477aa18a8458b4690e3da31c3600042a3fa595a660b22c268da12df1"),
    ("pcode", "694d78adf4146eea46802fa6d81a88d428cb3a88275e8378afd5dcfd0016eef4"),
    ("correlate", "9c911e42ea7d40a941d7c7ff92bdea5c385acc85c71015da633205464ff038f7"),
])
def test_python_reference_remains_accepted_v1(name, expected):
    assert hashlib.sha256(Path(f"analyzer/native_{name}.py").read_bytes()).hexdigest() == expected
