import pytest

import fetch


class StubResponse:

    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


@pytest.fixture
def stub_post(monkeypatch):
    calls = []

    def install(body):
        def fake_post(url, headers=None, json=None, timeout=None):
            calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
            return StubResponse(body)

        monkeypatch.setattr(fetch.requests, "post", fake_post)
        return calls

    return install


@pytest.fixture
def cli(monkeypatch, tmp_path):
    def install(*args, key="test-key"):
        monkeypatch.setattr(fetch.sys, "argv", ["fetch.py", "--output", str(tmp_path / "iocs.json"), *args])
        monkeypatch.delenv("AUTH_KEY", raising=False)
        if key is not None:
            monkeypatch.setenv("AUTH_KEY", key)

    return install
