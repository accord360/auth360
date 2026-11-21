#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright==1.64.0"]
# ///
"""Preserved browser journey for the legacy operator-role fixture stack.

Run with uv. Requires Chrome CDP plus E2E_REALM_ID, E2E_OTHER_REALM_ID,
E2E_OPERATOR_PASSWORD and the legacy operator_role_assignments fixture tables.
This is not the replacement management/Realm identity suite; current Start
browser verification lives in apps/auth360-web-old/tests.
"""

import argparse
import json
import os
import re
import subprocess
import uuid
from urllib.parse import quote

from journey_support import ROOT
from playwright.sync_api import expect, sync_playwright


def required(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def switch_role(realm, role):
    # Retains the original dedicated fixture's role-switch mechanism. Run only
    # against its disposable database, never a shared development deployment.
    realm, role = realm.replace("'", "''"), role.replace("'", "''")
    sql = (
        "BEGIN; "
        f"UPDATE operator_role_assignments SET role_id='{role}', realm_id='{realm}' WHERE revoked_at IS NULL; "
        "UPDATE authorization_state SET revision=revision+1, updated_at=now() WHERE singleton=true; COMMIT"
    )
    subprocess.run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "auth360",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def check_secret_absence(sentinels, content, surface):
    if any(secret in content for secret in sentinels):
        raise AssertionError(f"{surface} leaked a synthetic password")


def run():
    realm, foreign = required("E2E_REALM_ID"), required("E2E_OTHER_REALM_ID")
    operator_password = required("E2E_OPERATOR_PASSWORD")
    operator_login = os.environ.get("E2E_OPERATOR_LOGIN", "principal.e2e")
    base = os.environ.get("AUTH360_E2E_BASE_URL", "http://localhost:3000").rstrip("/")
    cdp = os.environ.get("AUTH360_E2E_CDP_URL", "http://127.0.0.1:9223")
    marker = uuid.uuid4().hex[:8]
    original, updated = f"Principal E2E {marker}", f"Principal E2E {marker} Updated"
    primary, secondary = (
        f"principal-{marker}@example.test",
        f"principal-{marker}+secondary@example.test",
    )
    initial, replacement, security = (
        f"Synthetic-{uuid.uuid4()}-Aa1!" for _ in range(3)
    )
    sentinels = [initial, replacement, security, operator_password]
    with sync_playwright() as playwright:
        browser = playwright.chromium.connect_over_cdp(cdp)
        context = browser.new_context()
        page = context.new_page()
        responses, browser_logs, management_requests = [], [], []
        page.on(
            "response",
            lambda response: responses.append(response)
            if response.url.startswith(base)
            else None,
        )
        page.on("console", lambda message: browser_logs.append(message.text))
        page.on("pageerror", lambda error: browser_logs.append(str(error)))
        page.on(
            "request",
            lambda request: management_requests.append(request)
            if "/api/management/" in request.url
            else None,
        )

        def text(value):
            expect(page.get_by_text(value, exact=False).first).to_be_visible()

        def login(path):
            context.clear_cookies()
            page.goto(base + "/auth/start?return_to=" + quote(path, safe=""))
            page.locator("input[name=login_name]").fill(operator_login)
            page.locator("input[name=password]").fill(operator_password)
            page.locator("input[name=password]").press("Enter")
            expect(page).to_have_url(base + path)
            text("Auth360")

        def submit(text_value):
            page.locator("form").filter(has_text=text_value).first.evaluate(
                "form => form.requestSubmit()"
            )

        def button(label):
            page.get_by_role("button", name=label, exact=True).click()

        def replay(request):
            return context.request.post(
                request.url,
                data=request.post_data,
                headers={"Content-Type": "application/json", "Origin": base},
            )

        try:
            switch_role(realm, "rol_realm_administrator")
            login(f"/realms/{realm}/users")
            button("Create User")
            text(f"Create User in {realm}")
            page.get_by_label("Display name", exact=True).fill(original)
            page.get_by_label("Primary email", exact=True).fill(primary)
            page.get_by_label("Optional initial password", exact=True).fill(initial)
            submit("Primary email")
            expect(page).to_have_url(
                re.compile(
                    re.escape(base + f"/realms/{realm}/users/") + r"usr_[0-9a-f]{32}$"
                )
            )
            user = page.url.rsplit("/", 1)[-1]
            text(original)
            for section in (
                "Overview",
                "Identifiers",
                "Credentials",
                "Activity",
                "Safe Raw / JSON",
            ):
                text(section)
            page.get_by_label("Display name", exact=True).fill(updated)
            submit("Save profile")
            text(updated)
            page.get_by_placeholder("Add secondary email", exact=True).fill(secondary)
            submit("Add identifier")
            row = page.get_by_role("row").filter(has_text=secondary)
            row.get_by_role("button", name="Make primary", exact=True).click()
            expect(row).to_contain_text("Primary")
            page.get_by_label("Set or replace password", exact=True).fill(replacement)
            page.get_by_label("Confirm password", exact=True).fill(replacement)
            submit("Set or replace password")
            for field in page.locator("input[type=password]").all():
                expect(field).to_have_value("")
            text("Revoked")
            text("Active")
            button("Disable")
            text("Disable User?")
            expect(page.locator("body")).to_contain_text(
                re.compile(
                    r"no general application (?:login or )?Sessions (?:currently )?exist to revoke",
                    re.I,
                )
            )
            button("Disable User")
            button("Re-enable")
            page.reload()
            text(updated)
            for event in (
                "user.created",
                "user.updated",
                "user.identifier.added",
                "user.identifier.primary_changed",
                "user.password.replaced",
                "user.disabled",
                "user.enabled",
                "Open full audit log",
            ):
                text(event)
            profile = next(
                (
                    request
                    for request in reversed(management_requests)
                    if request.method == "POST"
                    and request.url.endswith(f"/users/{user}")
                ),
                None,
            )
            if profile is None or not profile.post_data:
                raise AssertionError("Profile mutation was not captured")
            page.goto(base + f"/realms/{foreign}/users/{user}")
            expect(page.locator("body")).to_contain_text(
                re.compile(r"not permitted|Request failed|Not Found")
            )
            expect(page.locator("body")).not_to_contain_text(updated)
            switch_role(realm, "rol_auditor")
            login(f"/realms/{realm}/users/{user}")
            text(updated)
            expect(
                page.get_by_role(
                    "button",
                    name=re.compile(
                        r"^(Disable|Re-enable|Save profile|Set password|Add identifier)$"
                    ),
                )
            ).to_have_count(0)
            refusal = replay(profile)
            if refusal.status < 400 or not re.search(
                r"403|forbidden|not permitted", refusal.text(), re.I
            ):
                raise AssertionError("Crafted Auditor mutation was not denied")
            check_secret_absence(sentinels, refusal.text(), "Auditor refusal")
            switch_role(realm, "rol_security_administrator")
            login(f"/realms/{realm}/users/{user}")
            text("Credentials")
            expect(page.locator("body")).not_to_contain_text("Save profile")
            expect(page.locator("body")).not_to_contain_text("Add identifier")
            text("Set password")
            refusal = replay(profile)
            if refusal.status < 400 or not re.search(
                r"403|forbidden|not permitted", refusal.text(), re.I
            ):
                raise AssertionError(
                    "Crafted Security Administrator profile mutation was not denied"
                )
            page.get_by_label("Set or replace password", exact=True).fill(security)
            page.get_by_label("Confirm password", exact=True).fill(security)
            submit("Set or replace password")
            expect(page.locator("input[type=password]")).to_have_count(2)
            for field in page.locator("input[type=password]").all():
                expect(field).to_have_value("")
            bodies = []
            for response in responses:
                try:
                    bodies.append(response.text())
                except Exception:
                    # Redirect/evicted bodies are not exposed by the browser.
                    continue
            surfaces = {
                "rendered HTML": page.content(),
                "storage and URLs": page.evaluate(
                    "() => JSON.stringify({local: {...localStorage}, session: {...sessionStorage}, url: location.href, resources: performance.getEntriesByType('resource').map(entry => entry.name)})"
                ),
                "cookies": json.dumps(context.cookies()),
                "browser logs": "\n".join(browser_logs),
                "network responses": "\n".join(bodies),
            }
            for surface, content in surfaces.items():
                check_secret_absence(sentinels, content, surface)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "user_id": user,
                        "checks": [
                            "realm_administrator_user_journey",
                            "auditor_read_only_and_crafted_denial",
                            "security_administrator_credential_only",
                            "cross_realm_non_disclosure",
                            "browser_secret_surfaces",
                        ],
                    },
                    indent=2,
                )
            )
        finally:
            try:
                switch_role(realm, "rol_realm_administrator")
            finally:
                context.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    run()


if __name__ == "__main__":
    main()
