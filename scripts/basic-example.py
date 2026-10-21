#!/usr/bin/env python3
"""Request an Auth360 machine token and exercise the protected Hello API.

Credentials and tokens stay in memory; the optional local env file is never
executed as shell code. Run the resource server separately with --serve.
"""

import argparse
import base64
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "apps/examples/basic-example"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def configuration(path):
    values = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, separator, value = line.partition("=")
            if not separator or not name.strip().isidentifier():
                raise ValueError("Invalid environment file entry.")
            parts = shlex.split(value, comments=True)
            if len(parts) > 1:
                raise ValueError("Quote environment values containing whitespace.")
            values[name.strip()] = parts[0] if parts else ""
    return values | dict(os.environ)


def trusted_url(value):
    parsed = urlsplit(value)
    if (
        parsed.username
        or parsed.password
        or parsed.fragment
        or not parsed.hostname
        or (
            parsed.scheme != "https"
            and not (
                parsed.scheme == "http"
                and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            )
        )
    ):
        raise ValueError("Use HTTPS, or HTTP on loopback for local development.")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=EXAMPLE / ".env")
    parser.add_argument(
        "--serve", action="store_true", help="Run the protected resource server"
    )
    parser.add_argument("--name", default="Finsnap")
    args = parser.parse_args()
    config = configuration(args.env_file)
    for key in ("AUTH360_ISSUER", "AUTH360_AUDIENCE", "AUTH360_REQUIRED_SCOPE"):
        if not config.get(key):
            raise ValueError(f"Set {key} in the environment or local .env file.")
    issuer = trusted_url(config["AUTH360_ISSUER"].rstrip("/"))
    if args.serve:
        # The resource server has no need to receive the client's credential.
        server_env = {
            key: value
            for key, value in config.items()
            if key not in {"AUTH360_CLIENT_ID", "AUTH360_CLIENT_SECRET"}
        }
        return subprocess.call(
            ["cargo", "run", "--locked", "-p", "auth360-hello-resource-server"],
            cwd=ROOT,
            env=server_env,
        )
    for key in ("AUTH360_CLIENT_ID", "AUTH360_CLIENT_SECRET"):
        if not config.get(key):
            raise ValueError(f"Set {key} in the environment or local .env file.")
    client_id = config["AUTH360_CLIENT_ID"]
    secret = config["AUTH360_CLIENT_SECRET"]
    # OAuth HTTP Basic authentication form-encodes both credential components.
    basic = base64.b64encode(
        f"{quote(client_id, safe='')}:{quote(secret, safe='')}".encode()
    ).decode()
    opener = build_opener(NoRedirect())
    request = Request(
        f"{issuer}/oauth/token",
        data=urlencode(
            {
                "grant_type": "client_credentials",
                "scope": config["AUTH360_REQUIRED_SCOPE"],
            }
        ).encode(),
        headers={
            "Authorization": f"Basic {basic}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    with opener.open(request, timeout=15) as response:
        token = json.load(response)
    access_token = token.get("access_token")
    if (
        not isinstance(access_token, str)
        or token.get("token_type", "").lower() != "bearer"
    ):
        raise ValueError("Auth360 did not return a Bearer access token.")
    base_url = trusted_url(
        config.get("HELLO_BASE_URL", "http://127.0.0.1:4010").rstrip("/")
    )
    with opener.open(
        Request(
            f"{base_url}/hello/{quote(args.name, safe='')}",
            headers={"Authorization": f"Bearer {access_token}"},
        ),
        timeout=15,
    ) as response:
        message = response.read(4096).decode()
    print(
        "Auth360 minted a token; the example verified its signature, issuer, audience and scope."
    )
    print(message)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except HTTPError as error:
        # Do not print response bodies, request headers, credentials or tokens.
        print(
            f"Request failed (HTTP {error.code}). Check the client, scope and server configuration.",
            file=sys.stderr,
        )
        sys.exit(1)
    except (URLError, OSError, ValueError, KeyError) as error:
        message = (
            str(error)
            if isinstance(error, ValueError)
            else "Could not reach or run the configured service."
        )
        print(message, file=sys.stderr)
        sys.exit(1)
