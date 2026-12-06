"""recon runs its modules concurrently, and crt.sh is still downloaded once."""

import threading
import time

from rangus.core.models import EmailResult, SubdomainResult
from rangus.modules import emails, recon, subdomains


def test_modules_run_concurrently(monkeypatch):
    # Each module waits for the other to start; run sequentially this would
    # time out instead of meeting at the barrier.
    barrier = threading.Barrier(2, timeout=5)

    def fake_subs(domain, verbose=True):
        barrier.wait()
        return [SubdomainResult(subdomain="www.example.com", source="crt.sh")]

    def fake_emails(domain, limit, max_dorks, verbose):
        barrier.wait()
        return [EmailResult(email="jane@example.com", source="certs")]

    monkeypatch.setattr(subdomains, "run", fake_subs)
    monkeypatch.setattr(emails, "run", fake_emails)

    report, sections = recon.run("example.com", verbose=False)
    assert sections == ["subdomains", "emails"]
    assert [s.subdomain for s in report.subdomains] == ["www.example.com"]
    assert [e.email for e in report.emails] == ["jane@example.com"]


def test_one_failing_module_does_not_stop_the_other(monkeypatch):
    def broken(domain, verbose=True):
        raise RuntimeError("all subdomain sources failed")

    monkeypatch.setattr(subdomains, "run", broken)
    monkeypatch.setattr(
        emails, "run", lambda *a, **k: [EmailResult(email="jane@example.com", source="certs")]
    )

    report, sections = recon.run("example.com", verbose=False)
    assert sections == ["emails"]
    assert report.notes == ["subdomains failed: all subdomain sources failed"]
    assert len(report.emails) == 1


def _concurrent_calls(n):
    results, errors = [], []

    def call():
        try:
            results.append(subdomains.crtsh_identities("example.com"))
        except RuntimeError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=call) for _ in range(n)]
    for t in threads:
        t.start()
    return threads, results, errors


def _wait_until_download_started(calls):
    deadline = time.monotonic() + 5
    while not calls and time.monotonic() < deadline:
        time.sleep(0.001)
    # Give the other threads time to queue up behind the in-flight download.
    time.sleep(0.2)


def test_concurrent_crtsh_callers_share_one_download(monkeypatch):
    release = threading.Event()
    calls = []

    def slow_json(url, retries=None, timeout=None):
        calls.append(url)
        release.wait(5)
        return [{"name_value": "www.example.com\njane@example.com"}]

    monkeypatch.setattr(subdomains, "fetch_json", slow_json)
    threads, results, errors = _concurrent_calls(4)
    _wait_until_download_started(calls)
    release.set()
    for t in threads:
        t.join(5)

    assert len(calls) == 1
    assert not errors
    assert results == [["www.example.com", "jane@example.com"]] * 4


def test_concurrent_crtsh_callers_share_a_failure_but_it_is_not_cached(monkeypatch):
    release = threading.Event()
    answers = [RuntimeError("502"), [{"name_value": "a.example.com"}]]
    calls = []

    def flaky_json(url, retries=None, timeout=None):
        calls.append(url)
        release.wait(5)
        value = answers.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(subdomains, "fetch_json", flaky_json)
    threads, results, errors = _concurrent_calls(3)
    _wait_until_download_started(calls)
    release.set()
    for t in threads:
        t.join(5)

    assert len(calls) == 1
    assert len(errors) == 3 and not results
    assert subdomains.crtsh_identities("example.com") == ["a.example.com"]
    assert len(calls) == 2
