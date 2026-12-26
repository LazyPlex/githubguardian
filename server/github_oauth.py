from __future__ import annotations

import os
from urllib.parse import urlencode, urlparse

import requests

# Least privilege: the scanner only reads public repositories and the
# signed-in user's profile by default. The classic OAuth "repo" scope grants
# full read/write access to every private repository the user can reach, so
# it is requested only when the operator explicitly opts in to private-repo
# scanning. A GitHub App with per-repository, read-only Contents permission
# is the rebuild target and removes this scope entirely.
DEFAULT_SCOPES = ("read:user",)
PRIVATE_REPO_SCOPES = ("read:user", "repo")


def oauth_scopes(env=None) -> tuple[str, ...]:
    env = os.environ if env is None else env
    if env.get("GUARDIAN_ALLOW_PRIVATE_REPOS", "").strip() == "1":
        return PRIVATE_REPO_SCOPES
    return DEFAULT_SCOPES


def validate_redirect_uri(uri: str) -> str:
    parsed = urlparse(uri)
    if parsed.scheme == "https" and parsed.hostname:
        return uri
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}:
        return uri
    raise ValueError("GITHUB_OAUTH_REDIRECT_URI must be HTTPS (http allowed only for localhost)")


class GitHubOAuth:
    def __init__(self):
        self.client_id = os.getenv("GITHUB_CLIENT_ID")
        self.client_secret = os.getenv("GITHUB_CLIENT_SECRET")
        self.redirect_uri = validate_redirect_uri(
            os.getenv("GITHUB_OAUTH_REDIRECT_URI", "http://localhost:8000/auth/github/callback")
        )

    @property
    def configured(self):
        return bool(self.client_id and self.client_secret)

    def authorize_url(self, state):
        return "https://github.com/login/oauth/authorize?" + urlencode(
            {
                "client_id": self.client_id,
                "redirect_uri": self.redirect_uri,
                "scope": " ".join(oauth_scopes()),
                "state": state,
            }
        )

    def exchange(self, code):
        response = requests.post(
            "https://github.com/login/oauth/access_token",
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "code": code,
                "redirect_uri": self.redirect_uri,
            },
            headers={"Accept": "application/json"},
            timeout=15,
        )
        response.raise_for_status()
        data = response.json()
        if "access_token" not in data:
            raise RuntimeError("GitHub OAuth failed")
        return data["access_token"]

    def user(self, token):
        response = requests.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            timeout=15,
        )
        response.raise_for_status()
        return response.json()
