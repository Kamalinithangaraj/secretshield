
"""GitHub App authentication for SecretShield."""

import os
import time
from pathlib import Path

import httpx
import jwt
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

GITHUB_API = "https://api.github.com"
GITHUB_HEADERS_VERSION = "2022-11-28"


def _app_headers() -> dict:
    """Return authentication headers for GitHub App API requests."""
    return {
        "Authorization": f"Bearer {generate_app_jwt()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_HEADERS_VERSION,
    }


def generate_app_jwt() -> str:
    """Generate a short-lived JWT for GitHub App authentication."""

    app_id = os.getenv("GITHUB_APP_ID")
    private_key_path = os.getenv("GITHUB_APP_PRIVATE_KEY_PATH")

    if not app_id or not private_key_path:
        raise RuntimeError("GitHub App ID or private key path is missing.")

    key_path = PROJECT_ROOT / private_key_path

    if not key_path.is_file():
        raise RuntimeError("GitHub App private key file was not found.")

    private_key = key_path.read_text(encoding="utf-8")

    now = int(time.time())

    payload = {
        "iat": now - 60,
        "exp": now + 540,
        "iss": app_id,
    }

    return jwt.encode(payload, private_key, algorithm="RS256")


def get_app_details() -> dict:
    """Retrieve public details about the configured GitHub App."""

    response = httpx.get(
        f"{GITHUB_API}/app",
        headers=_app_headers(),
        timeout=15.0,
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Could not retrieve GitHub App details "
            f"(HTTP {response.status_code})."
        )

    return response.json()


def verify_app_authentication() -> dict:
    """Verify GitHub App credentials without exposing the JWT."""

    app_data = get_app_details()

    return {
        "authenticated": True,
        "app_name": app_data.get("name"),
        "app_id": app_data.get("id"),
    }


def get_app_installation_url() -> str:
    """Build the GitHub page used to install this app."""

    app_data = get_app_details()
    slug = app_data.get("slug")

    if not isinstance(slug, str) or not slug:
        raise RuntimeError("GitHub did not return the SecretShield App slug.")

    return f"https://github.com/apps/{slug}/installations/new"


def get_installation_for_account(
    account_login: str,
    account_id: int | None = None,
) -> dict:
    """Find this GitHub App's installation on the authenticated account."""

    response = httpx.get(
        f"{GITHUB_API}/app/installations",
        headers=_app_headers(),
        params={"per_page": 100},
        timeout=15.0,
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Could not retrieve GitHub installations "
            f"(HTTP {response.status_code})."
        )

    for installation in response.json():
        account = installation.get("account") or {}

        login_matches = (
            account.get("login", "").casefold()
            == account_login.casefold()
        )

        id_matches = (
            account_id is None
            or account.get("id") == account_id
        )

        if login_matches and id_matches:
            return {
                "installation_id": installation["id"],
                "account_login": account.get("login"),
                "account_id": account.get("id"),
                "target_type": installation.get("target_type"),
            }

    raise RuntimeError(
        f"No SecretShield installation found for {account_login}. "
        "Please install the SecretShield GitHub App and grant repository access."
    )


def get_installation_settings_url(installation_id: int) -> str:
    """Build the GitHub settings page for an existing installation."""

    return (
        "https://github.com/settings/installations/"
        f"{installation_id}"
    )


def create_installation_access_token(
    installation_id: int,
    repository_names: list[str] | None = None,
) -> str:
    """Create a short-lived installation access token."""

    payload = {}

    if repository_names:
        payload["repositories"] = repository_names

    response = httpx.post(
        f"{GITHUB_API}/app/installations/"
        f"{installation_id}/access_tokens",
        headers=_app_headers(),
        json=payload,
        timeout=15.0,
    )

    if response.status_code != 201:
        raise RuntimeError(
            f"Could not create installation access token "
            f"(HTTP {response.status_code})."
        )

    token = response.json().get("token")

    if not token:
        raise RuntimeError("GitHub did not return an installation access token.")

    return token


def list_installation_repositories(access_token: str) -> list[dict]:
    """List repositories accessible to an installation token."""

    response = httpx.get(
        f"{GITHUB_API}/installation/repositories",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_HEADERS_VERSION,
        },
        params={"per_page": 100},
        timeout=15.0,
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Could not list installed repositories "
            f"(HTTP {response.status_code})."
        )

    return [
        {
            "name": repo["name"],
            "full_name": repo["full_name"],
            "private": repo["private"],
            "default_branch": repo.get("default_branch"),
        }
        for repo in response.json().get("repositories", [])
    ]
