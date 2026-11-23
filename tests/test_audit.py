"""The audit trail: events carry only the fields on the list, and a sink
that fails never fails the request, nor loses the line."""

from __future__ import annotations

import io
import json

import pytest

from gatehouse_issuer.server.audit import FIELDS, AuditSink, CallableSink, JsonlSink, event


def test_an_event_keeps_listed_fields_and_drops_empty_ones():
    record = event("token_issued", outcome="ok", sub="alice", jti="j1", scope="", aud=[], reason=None, count=0,
                   dev=False)
    assert list(record) == ["ts", "event", "outcome", "jti", "sub", "count", "dev"]
    assert record["event"] == "token_issued" and record["ts"].endswith("+00:00")
    assert record["count"] == 0 and record["dev"] is False, "falsy values that say something are kept"


def test_an_unknown_field_is_refused_so_a_token_cant_slip_in():
    with pytest.raises(ValueError, match=r"unknown audit fields: \['access_token', 'refresh_token'\]"):
        event("token_issued", outcome="ok", access_token="eyJ...", refresh_token="gir_...")


def test_ts_and_event_cant_be_overridden():
    record = event("x", outcome="ok", ts="1970-01-01T00:00:00+00:00", event="forged")
    assert FIELDS[:2] == ("ts", "event")
    assert record["event"] == "x" and record["ts"] != "1970-01-01T00:00:00+00:00"


def test_the_sinks_are_audit_sinks():
    assert isinstance(JsonlSink(stream=io.StringIO()), AuditSink)
    assert isinstance(CallableSink(print), AuditSink)


def test_jsonl_appends_one_line_per_event_to_a_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text('{"earlier": true}\n')
    sink = JsonlSink(path)
    sink.write(event("a", outcome="ok", sub="alice"))
    sink.write(event("b", outcome="refused", reason="nope — ünïcode"))
    sink.close()
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3 and json.loads(lines[0]) == {"earlier": True}, "appended, never truncated"
    assert json.loads(lines[1])["sub"] == "alice"
    assert "ünïcode" in lines[2], "written as UTF-8, not escaped"


def test_jsonl_expands_a_home_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    sink = JsonlSink("~/audit.jsonl")
    sink.write(event("a", outcome="ok"))
    sink.close()
    assert (tmp_path / "audit.jsonl").exists()


def test_jsonl_writes_to_stdout_by_default_and_for_a_dash(capsys):
    JsonlSink().write(event("a", outcome="ok"))
    JsonlSink("-").write(event("b", outcome="ok"))
    out = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["event"] for line in out] == ["a", "b"]


def test_closing_a_sink_leaves_a_stream_it_didnt_open():
    stream = io.StringIO()
    sink = JsonlSink(stream=stream)
    sink.write(event("a", outcome="ok"))
    sink.close()
    assert not stream.closed and '"event": "a"' in stream.getvalue()


def test_a_jsonl_sink_that_fails_writes_the_line_to_stderr(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    sink = JsonlSink(path)
    sink.close()  # writing to a closed file raises ValueError
    sink.write(event("token_issued", outcome="ok", jti="j-1"))
    err = capsys.readouterr().err
    assert "audit sink failed (ValueError)" in err and '"jti": "j-1"' in err, "the trail doesn't vanish"

    class Full(io.StringIO):
        def write(self, s):
            raise OSError("no space left on device")

    JsonlSink(stream=Full()).write(event("token_issued", outcome="ok", jti="j-2"))
    err = capsys.readouterr().err
    assert "audit sink failed (OSError)" in err and '"jti": "j-2"' in err


def test_a_callable_sink_hands_over_a_copy():
    seen = []
    record = event("a", outcome="ok")
    CallableSink(seen.append).write(record)
    assert seen == [record] and seen[0] is not record


def test_a_callable_sink_that_raises_never_fails_the_request(capsys):
    def broken(record):
        raise RuntimeError("queue is down")

    CallableSink(broken).write(event("token_issued", outcome="ok", jti="j-3"))
    err = capsys.readouterr().err
    assert "audit sink failed (RuntimeError)" in err and '"jti": "j-3"' in err
    assert "queue is down" not in err, "only the exception's type, never its message"


def test_a_failing_sink_doesnt_fail_a_sign_in(tmp_path, capsys):
    from starlette.testclient import TestClient

    from gatehouse_issuer.server import build_issuer, create_app
    from gatehouse_issuer.server.upstream.oidc import OidcUpstream

    from .server_support import AGENT_AUD, EXCHANGE, ID_TOKEN, IDP, IDP_CLIENT, Harness

    h = Harness(tmp_path)

    def broken(record):
        raise RuntimeError("down")

    issuer = build_issuer(h.config, audit=CallableSink(broken), upstream=OidcUpstream(IDP, IDP_CLIENT, keys=h.idp.keys))
    http = TestClient(create_app(issuer))
    r = http.post("/token", data={"grant_type": EXCHANGE, "subject_token": h.idp.id_token(),
                                  "subject_token_type": ID_TOKEN, "client_id": "web", "resource": AGENT_AUD})
    assert r.status_code == 200
    err = capsys.readouterr().err
    assert "audit sink failed" in err and r.json()["access_token"] not in err
