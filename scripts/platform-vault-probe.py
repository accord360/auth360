"""Native-form and connector-custody probe, only for disposable vault fixtures.

Run inside the fixture worker; credentials and tokens stay in process memory.
"""

import http.cookiejar
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    if not os.environ["COMPOSE_PROJECT_NAME"].startswith("auth360-vault-"):
        raise RuntimeError("This probe requires an isolated vault fixture")
    deployment, directory = (
        os.environ["FIXTURE_DEPLOYMENT"],
        os.environ["FIXTURE_DIRECTORY"],
    )
    password = os.environ["FIXTURE_PASSWORD"]
    api_port = int(os.environ["FIXTURE_API_PORT"])
    prefix = "/customer-identity/" + deployment
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect()
    )

    def request(path, body=None, token=None, ui=False):
        port = api_port + 1000 if ui else api_port
        headers = {"Host": "localhost:3000" if ui else f"localhost:{api_port}"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if body is not None:
            headers["Content-Type"] = (
                "application/x-www-form-urlencoded" if ui else "application/json"
            )
            headers["Origin"] = "http://localhost:3000"
            body = (
                urllib.parse.urlencode(body).encode()
                if ui
                else json.dumps(body).encode()
            )
        req = urllib.request.Request(
            f"http://host.docker.internal:{port}" + path, body, headers
        )
        try:
            response = opener.open(req, timeout=10)
        except urllib.error.HTTPError as response:
            return response.code, response.read().decode()
        return response.status, response.read().decode()

    route = f"/v1/admin/identity-directories/{directory}/connectors"
    status, _ = request(route)
    assert status == 401, "Unauthenticated connector access was not rejected"
    status, body = request(
        "/v1/admin/auth/login",
        {"identifier": "vault@example.test", "password": password},
    )
    assert status == 200, f"Fixture administrator login failed (HTTP {status})"
    token = json.loads(body)["access_token"]
    status, body = request(route, token=token)
    assert status == 200 and "vault_unavailable" not in body
    if not json.loads(body)["items"]:
        status, body = request(
            route,
            {
                "name": "Fixture Calendar",
                "kind": "google_calendar",
                "configuration": None,
                "client_id": "fixture-client",
                "client_secret": "fixture-provider-secret",
                "enabled": False,
                "expected_revision": None,
            },
            token,
        )
        assert status == 200, "Fixture connector credential encryption failed"
    assert "fixture-provider-secret" not in body, "Provider secret was exposed"
    status, login = request(prefix + "/admin/login", ui=True)
    assert status == 200
    csrf = re.search(r'name="_csrf"[^>]*value="([^"]+)"', login)
    assert csrf, "Native login CSRF field missing"
    status, _ = request(
        prefix + "/admin/login",
        {
            "identifier": "vault@example.test",
            "password": password,
            "_csrf": csrf[1],
        },
        ui=True,
    )
    assert status == 303, "Native administrator login failed"
    status, page = request(
        prefix + f"/admin/identity-directories/{directory}/connectors", ui=True
    )
    assert (
        status == 200 and "Page unavailable" not in page and "Fixture Calendar" in page
    )
    print(
        "Authenticated Connected apps, write-only credential storage and unauthorized denial verified"
    )


if __name__ == "__main__":
    main()
