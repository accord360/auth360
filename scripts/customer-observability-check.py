"""Verify the running optional customer observability stack using real HTTP requests.

No identity is created or altered. --exercise-outage temporarily stops only the
customer collector and restores it in finally. Credentials stay in environment.
"""

import argparse
import base64
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request


def fetch(url, headers=None, data=None):
    with urllib.request.urlopen(
        urllib.request.Request(url, data=data, headers=headers or {}), timeout=10
    ) as response:
        return response.read()


def get_json(url, headers=None):
    return json.loads(fetch(url, headers))


def eventually(check, label, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                print(f"PASS {label}", flush=True)
                return result
        except (OSError, KeyError, AssertionError):
            pass
        time.sleep(2)
    raise AssertionError(f"Timed out: {label}")


def denied_login(origin, canary):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    html = browser.open(origin + "/admin/login", timeout=10).read().decode()
    csrf = re.search(r'name="_csrf" value="([^"]+)"', html)[1]
    request = urllib.request.Request(
        origin + "/admin/login?telemetry_canary=" + canary,
        data=urllib.parse.urlencode(
            {"_csrf": csrf, "identifier": canary + "@example.test", "password": canary}
        ).encode(),
        headers={"Origin": origin, "Authorization": "Bearer " + canary},
    )
    try:
        response = browser.open(request, timeout=15)
        status = response.status
        response.read()
    except urllib.error.HTTPError as error:
        status = error.code
        error.read()
    assert status in (200, 400, 401, 403), f"Unexpected login response: {status}"
    assert not any(cookie.name == "customer_ui_admin" for cookie in jar)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exercise-outage", action="store_true")
    parser.add_argument("--exercise-recreation", action="store_true")
    args = parser.parse_args()
    ui = os.environ.get("CUSTOMER_UI_PUBLIC_ORIGIN", "http://localhost:3012")
    api = os.environ.get("CUSTOMER_CHECK_API_URL", "http://localhost:3002")
    jaeger = os.environ.get("CUSTOMER_CHECK_JAEGER_URL", "http://localhost:16687")
    loki = os.environ.get("CUSTOMER_CHECK_LOKI_URL", "http://localhost:3101")
    prom = os.environ.get("CUSTOMER_CHECK_PROMETHEUS_URL", "http://localhost:9091")
    grafana = os.environ.get("CUSTOMER_CHECK_GRAFANA_URL", "http://localhost:3013")
    password = os.environ["CUSTOMER_GRAFANA_ADMIN_PASSWORD"]
    user = os.environ.get("CUSTOMER_GRAFANA_ADMIN_USER", "admin")
    headers = {
        "Authorization": "Basic "
        + base64.b64encode(f"{user}:{password}".encode()).decode()
    }
    # Docker Fluent Forward timestamps have second precision.
    started = time.time_ns() - 2_000_000_000
    canary = "telemetry-secret-" + secrets.token_hex(12)
    for base in (ui, api):
        eventually(lambda b=base: fetch(b + "/health/ready"), "application readiness")
    denied_login(ui, canary)

    def correlated_trace():
        query = urllib.parse.urlencode(
            {"service": "customer-identity-ui", "limit": 100, "start": started // 1000}
        )
        for trace in get_json(jaeger + "/api/traces?" + query)["data"]:
            services = {p["serviceName"] for p in trace["processes"].values()}
            if {"customer-identity-api", "customer-identity-ui"} <= services:
                assert canary not in json.dumps(trace)
                return trace["traceID"]
        return None

    trace_id = eventually(
        correlated_trace, "Jaeger shared UI/API trace without secret canary"
    )

    def logs(service, match=None):
        query = '{service_name="' + service + '"}'
        if match:
            query += ' |= "' + match + '"'
        params = urllib.parse.urlencode(
            {"query": query, "start": started, "end": time.time_ns(), "limit": 1000}
        )
        return get_json(loki + "/loki/api/v1/query_range?" + params)["data"]["result"]

    for service in ("customer-identity-api", "customer-identity-ui"):
        eventually(
            lambda s=service: logs(s, trace_id), f"Loki {service} correlated log"
        )
        assert canary not in json.dumps(logs(service)), (
            "Sensitive request leaked into logs"
        )
    print("PASS log secret-canary exclusion", flush=True)

    for query, label in (
        (
            'customer_http_requests_total{service_name="customer-identity-api"}',
            "native API request metric",
        ),
        (
            'customer_span_calls_total{service_name="customer-identity-ui"}',
            "span-derived UI request metric",
        ),
    ):

        def metric(q=query):
            values = get_json(
                prom + "/api/v1/query?" + urllib.parse.urlencode({"query": q})
            )["data"]["result"]
            assert canary not in json.dumps(values)
            return any(float(value["value"][1]) > 0 for value in values)

        eventually(metric, label)

    sources = get_json(grafana + "/api/datasources", headers)
    assert {s["uid"] for s in sources} >= {
        "customer-prometheus",
        "customer-loki",
        "customer-jaeger",
    }
    dashboard = get_json(grafana + "/api/dashboards/uid/customer-identity", headers)
    assert len(dashboard["dashboard"]["panels"]) == 5
    source = next(s for s in sources if s["uid"] == "customer-loki")
    field = source["jsonData"]["derivedFields"][0]
    assert (
        field["datasourceUid"] == "customer-jaeger" and field["url"] == "${__value.raw}"
    )
    for uid in ("customer-prometheus", "customer-loki", "customer-jaeger"):
        health = get_json(grafana + f"/api/datasources/uid/{uid}/health", headers)
        assert health["status"] == "OK", (uid, health["status"])
    linked_trace = get_json(
        grafana + "/api/datasources/proxy/uid/customer-jaeger/api/traces/" + trace_id,
        headers,
    )
    assert linked_trace["data"][0]["traceID"] == trace_id
    print("PASS Grafana dashboard, data-source health and trace links", flush=True)

    if args.exercise_outage or args.exercise_recreation:
        compose = [
            "docker",
            "compose",
            "--env-file",
            "apps/customer-identity-api/.env",
            "-f",
            "infra/customer/compose.yml",
            "-f",
            "infra/customer/observability.yml",
        ]
    if args.exercise_outage:
        try:
            subprocess.run(
                [*compose, "stop", "customer-collector"],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            before = time.monotonic()
            denied_login(ui, "outage-" + secrets.token_hex(12))
            for base in (ui, api):
                fetch(base + "/health/ready")
            assert time.monotonic() - before < 15
            print(
                "PASS UI/API request and readiness with collector stopped", flush=True
            )
        finally:
            subprocess.run(
                [*compose, "start", "customer-collector"],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        eventually(lambda: fetch(ui + "/health/ready"), "post-outage readiness")
    if args.exercise_recreation:
        historical_time = time.time()
        subprocess.run(
            [
                *compose,
                "up",
                "-d",
                "--no-deps",
                "--force-recreate",
                "customer-loki",
                "customer-prometheus",
                "customer-grafana",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        for service in ("customer-identity-ui", "customer-identity-api"):
            eventually(
                lambda s=service: logs(s, trace_id),
                f"persisted {service} log after recreation",
            )

        def historical_metric():
            params = urllib.parse.urlencode(
                {
                    "query": 'customer_http_requests_total{service_name="customer-identity-api"}',
                    "time": historical_time,
                }
            )
            return get_json(prom + "/api/v1/query?" + params)["data"]["result"]

        eventually(historical_metric, "persisted historical metric after recreation")
        eventually(
            lambda: get_json(
                grafana + "/api/dashboards/uid/customer-identity", headers
            ),
            "persisted Grafana account and provisioned dashboard",
        )
    print(
        "Verified logs, traces, metrics and Grafana against real application traffic."
    )


if __name__ == "__main__":
    main()
