"""Basic tests for the email module (to be expanded)."""

from rangus.utils.dorks import build_email_dorks


def test_build_email_dorks_contains_domain():
    dorks = build_email_dorks("example.com")
    assert len(dorks) > 0
    assert all("example.com" in d for d in dorks)
