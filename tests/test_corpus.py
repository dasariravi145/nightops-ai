"""Verify persistent regression storage."""

import pytest

from agents import corpus
from agents.regression import run_case


def test_corpus_persistence():
    result = run_case(
        {
            "path": ".git/config",
            "expected": "denied",
        }
    )

    assert corpus.retain_cases([result])["added"] == 1
    assert corpus.retain_cases([result])["added"] == 0

    assert corpus.replay_corpus() == {
        "executed": 1,
        "passed": 1,
        "failed": 0,
    }


def test_invalid_corpus():
    corpus.CORPUS.write_text('[{"path": ".env", "expected": "allowed"}]')

    with pytest.raises(ValueError):
        corpus.load_cases()


def test_failed_case_not_retained():
    result = {
        "path": ".env",
        "expected": "denied",
        "passed": False,
    }

    assert corpus.retain_cases([result])["added"] == 0
    assert corpus.load_cases() == []
