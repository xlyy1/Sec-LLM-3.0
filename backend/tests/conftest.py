"""Shared fixtures for the backend test suite.

Scratch dirs: prefer ``scratch_dir`` over pytest's ``tmp_path`` on hosts where
a directory created with mode 0o700 is not readable by its own creator (some
Windows sandbox setups strip read access from 0o700 dirs, which makes
``tmp_path`` fail during setup, before the test body runs). ``scratch_dir``
creates a plain directory under the system temp root and always removes it.
"""

import os
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest


@pytest.fixture
def scratch_dir():
    """Writable, readable scratch directory removed after the test."""
    path = Path(tempfile.gettempdir()) / f"sec-llm-test-{uuid.uuid4().hex}"
    os.makedirs(str(path))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
