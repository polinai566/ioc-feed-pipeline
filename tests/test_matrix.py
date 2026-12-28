import json

import pytest

import fetch


def test_01_happy_path_artifact_and_gate_pass(cli, stub_post, make_record, capsys):
    records = [
        make_record(ioc=" Evil.Example.com ", id="1"),
        make_record(ioc="evil.example.com", id="2", malware_printable="OtherRAT"),
        make_record(ioc="bad.example.org", id="3", last_seen=None),
    ]
    out = cli("--threshold", "2")
    calls = stub_post({"query_status": "ok", "data": records})

    assert fetch.main() == 0
    captured = capsys.readouterr()
    assert "raw = 3" in captured.out
    assert "unique = 2" in captured.out
    assert "gate: PASS" in captured.out
    assert captured.err == ""

    assert len(calls) == 1
    assert calls[0]["url"] == fetch.URL
    assert calls[0]["headers"] == {"Auth-Key": "test-key"}
    assert calls[0]["json"] == {"query": "get_iocs", "days": 1}
    assert calls[0]["timeout"] == 10

    artifact = json.loads(out.read_text(encoding="utf-8"))
    assert set(artifact) == {"generated_at", "count", "iocs"}
    assert artifact["count"] == len(artifact["iocs"]) == 2
    first, second = artifact["iocs"]
    assert set(first) == set(fetch.FIELDS)
    assert first["ioc"] == "evil.example.com"
    assert first["id"] == "1"
    assert first["malware_printable"] == "AsyncRAT"
    assert first["first_seen"] == "2026-12-20T10:00:00Z"
    assert second["ioc"] == "bad.example.org"
    assert second["last_seen"] is None


def test_02_below_threshold_artifact_still_written(cli, stub_post, make_record, capsys):
    records = [make_record(ioc="a.example.com", id="1"), make_record(ioc="b.example.com", id="2")]
    out = cli("--threshold", "5")
    stub_post({"query_status": "ok", "data": records})

    assert fetch.main() == 1
    captured = capsys.readouterr()
    assert "unique = 2" in captured.out
    assert "gate: FAIL" in captured.out
    assert captured.err == ""

    artifact = json.loads(out.read_text(encoding="utf-8"))
    assert artifact["count"] == 2


def test_03_missing_auth_key_no_request(cli, stub_post, capsys):
    out = cli(key=None)
    calls = stub_post({"query_status": "ok", "data": []})

    assert fetch.main() == 2
    captured = capsys.readouterr()
    assert "AUTH_KEY" in captured.err
    assert calls == []
    assert not out.exists()


def test_04_http_error_maps_to_exit_2(cli, stub_post, capsys):
    out = cli()
    calls = stub_post({"query_status": "ok", "data": []}, status_code=401)

    assert fetch.main() == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("fetch failed:")
    assert len(calls) == 1
    assert not out.exists()


def test_05_api_refusal_maps_to_exit_2(cli, stub_post, capsys):
    out = cli()
    stub_post({"query_status": "no_results"})

    assert fetch.main() == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("bad response:")
    assert "no_results" in captured.err
    assert not out.exists()


def test_06_data_not_a_list_is_a_bad_response(cli, stub_post, capsys):
    out = cli()
    stub_post({"query_status": "ok", "data": {"a": "b"}})

    assert fetch.main() == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("bad response:")
    assert "normalize" not in captured.err
    assert "data" in captured.err
    assert not out.exists()


def test_07_null_ioc_kills_run_at_normalize(cli, stub_post, make_record, capsys):
    out = cli("--threshold", "1")
    stub_post({"query_status": "ok", "data": [make_record(ioc=None)]})

    assert fetch.main() == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("normalize/dedup failed:")
    assert not out.exists()


def test_08_bad_timestamp_kills_run_at_artifact(cli, stub_post, make_record, capsys):
    out = cli("--threshold", "1")
    stub_post({"query_status": "ok", "data": [make_record(id="42", first_seen="not-a-time")]})

    assert fetch.main() == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("artifact failed:")
    assert "first_seen" in captured.err
    assert "42" in captured.err
    assert not out.exists()


@pytest.mark.parametrize(
    "body",
    [
        {"query_status": "ok"},
        {"query_status": "ok", "data": None},
        {"query_status": "ok", "data": "abc"},
        {"query_status": "ok", "data": 5},
        {"query_status": "ok", "data": {}},
    ],
    ids=["missing-key", "null", "string", "int", "empty-dict"],
)
def test_09_non_list_data_variants_are_bad_response(cli, stub_post, capsys, body):
    out = cli()
    stub_post(body)

    assert fetch.main() == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("bad response:")
    assert "normalize" not in captured.err
    assert not out.exists()
