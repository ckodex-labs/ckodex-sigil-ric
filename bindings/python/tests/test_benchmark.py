"""Unit tests for bindings/python/benchmark.py timing math."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_benchmark_module():
    path = Path(__file__).resolve().parents[1] / "benchmark.py"
    spec = importlib.util.spec_from_file_location("sigil_python_benchmark", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_compute_ns_per_token_single_round() -> None:
    bench = _load_benchmark_module()
    assert bench.compute_ns_per_token([1000], 10) == 100


def test_compute_ns_per_token_round_count_invariant() -> None:
    bench = _load_benchmark_module()
    assert bench.compute_ns_per_token([1000] * 20, 10 * 20) == 100


def test_compute_ns_per_token_zero_tokens() -> None:
    bench = _load_benchmark_module()
    assert bench.compute_ns_per_token([500], 0) == 500
    assert bench.compute_ns_per_token([], 0) == 0
