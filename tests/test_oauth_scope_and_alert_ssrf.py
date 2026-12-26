import socket

import pytest

from server import alerts
from server.github_oauth import oauth_scopes, validate_redirect_uri


def test_default_oauth_scope_is_least_privilege():
    assert oauth_scopes({}) == ("read:user",)
    assert "repo" not in oauth_scopes({"GUARDIAN_ALLOW_PRIVATE_REPOS": "0"})


def test_private_repo_scope_requires_explicit_opt_in():
    assert oauth_scopes({"GUARDIAN_ALLOW_PRIVATE_REPOS": "1"}) == ("read:user", "repo")


def test_redirect_uri_must_be_https_except_localhost():
    assert validate_redirect_uri("https://guardian.example/auth/github/callback")
    assert validate_redirect_uri("http://localhost:8000/auth/github/callback")
    with pytest.raises(ValueError):
        validate_redirect_uri("http://guardian.example/auth/github/callback")


def _fake_dns(monkeypatch, addresses):
    monkeypatch.setattr(
        alerts.socket,
        "getaddrinfo",
        lambda host, port, proto=0: [(socket.AF_INET, socket.SOCK_STREAM, proto, "", (addr, port)) for addr in addresses],
    )


def test_slack_webhook_rejects_private_dns_answer(monkeypatch):
    _fake_dns(monkeypatch, ["169.254.169.254"])
    with pytest.raises(ValueError):
        alerts._validate_target("slack", "https://hooks.slack.com/services/example")


def test_slack_webhook_accepts_public_dns_answer(monkeypatch):
    _fake_dns(monkeypatch, ["93.184.216.34"])
    url = "https://hooks.slack.com/services/example"
    assert alerts._validate_target("slack", url) == url


def test_email_webhook_requires_allowlist(monkeypatch):
    _fake_dns(monkeypatch, ["93.184.216.34"])
    monkeypatch.delenv("GUARDIAN_EMAIL_WEBHOOK_HOSTS", raising=False)
    with pytest.raises(ValueError):
        alerts._validate_target("email", "https://hooks.example.com/alert")
