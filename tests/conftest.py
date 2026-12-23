import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
for sub in ("setuguard_app/backend", "setuguard_ps1", "bridge", "harness"):
    sys.path.insert(0, str(ROOT / sub))

import app as backend  # noqa: E402
from ps2_features import BANK_FINALIZED_FEATURES, CATEGORICAL_FEATURES  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_backend(monkeypatch, tmp_path):
    """Fresh analysis store, temporary upload dir, and no LLM (even if Ollama is running)."""
    monkeypatch.setattr(backend, "UPLOAD_DIR", tmp_path)
    backend._ANALYSES.clear()
    monkeypatch.setitem(sys.modules, "rag_report", None)  # makes `import rag_report` fail


@pytest.fixture
def client():
    return backend.app.test_client()


@pytest.fixture
def demo():
    """Load a recorded response from demo/ (real extractor output, no APK needed)."""
    return lambda name: json.loads((ROOT / "demo" / f"{name}.json").read_text())


@pytest.fixture
def features():
    """Minimal clean feature dict, overridable per test."""
    def make(**overrides):
        base = {
            "apk_path": "/nonexistent.apk", "sha256": "0" * 64, "package_name": "com.example.app",
            "permissions": [], "dangerous_permissions": [], "exported_components": [],
            "suspicious_apis": [], "suspicious_strings": [],
            "certificate": {"subject": "CN=x", "issuer": "CN=x", "sha256": "a" * 64,
                            "self_signed": True, "is_debug": False},
        }
        return {**base, **overrides}
    return make


@pytest.fixture
def accounts():
    """Synthetic accounts carrying the 18 bank features, indexed like DataSet.csv."""
    def make(ids):
        rng = np.random.default_rng(0)
        df = pd.DataFrame({c: rng.uniform(0, 100, len(ids)) for c in BANK_FINALIZED_FEATURES
                           if c not in CATEGORICAL_FEATURES}, index=ids)
        df["F3889"], df["F3891"] = "G365D", "salaried"
        return df
    return make
