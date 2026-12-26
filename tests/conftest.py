import pytest
import requests

import fetch


class StubResponse:
    """Minimal stand-in for requests.Response: body + HTTP status."""

    def __init__(self, body, status_code=200):
        self._body = body
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(
                f"{self.status_code} HTTP error for url: {fetch.URL}"
            )

    def json(self):
        return self._body


@pytest.fixture
def stub_post(monkeypatch):
    calls = []

    def install(body=None, *, status_code=200):
        def fake_post(url, headers=None, json=None, timeout=None):
            calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
            return StubResponse(body, status_code)

        monkeypatch.setattr(fetch.requests, "post", fake_post)
        return calls

    return install


@pytest.fixture
def cli(monkeypatch, tmp_path):
    def install(*args, key="test-key"):
        out = tmp_path / "iocs.json"
        monkeypatch.setattr(fetch.sys, "argv", ["fetch.py", "--output", str(out), *args])
        monkeypatch.delenv("AUTH_KEY", raising=False)
        if key is not None:
            monkeypatch.setenv("AUTH_KEY", key)
        return out

    return install


@pytest.fixture
def make_record():
    def build(ioc="evil.example.com", **overrides):
        record = {
            "id": "1000001",
            "ioc": ioc,
            "ioc_type": "domain",
            "first_seen": "2026-12-20 10:00:00 UTC",
            "last_seen": "2026-12-21 11:30:00 UTC",
            "threat_type": "botnet_cc",
            "malware_printable": "AsyncRAT",
            "confidence_level": 75,
            "reference": "",
            "tags": ["asyncrat"],
        }
        record.update(overrides)
        return record

    return build
