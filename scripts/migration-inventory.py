#!/usr/bin/env python3
"""Inventory mounted Rust routes independently of OpenAPI annotations.

Deliberately fails on unsupported router composition instead of treating a partial
scan as complete. Run from any directory; --check compares committed baselines.
"""

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / "apps/auth360-api-old/src"
OUT = ROOT / "docs/migrations"
REF = re.compile(
    r"\b((?:\w+::)*\w+)::((?:public_|self_service_|standalone_|management_)?router)\(\)"
)


def balanced(text, start, left="{", right="}"):
    depth, quoted, escaped = 0, False, False
    for pos in range(start, len(text)):
        char = text[pos]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char == left:
            depth += 1
        elif char == right:
            depth -= 1
            if depth == 0:
                return text[start + 1 : pos]
    raise ValueError("Unbalanced router expression")


def function(text, name):
    match = re.search(r"\bfn " + re.escape(name) + r"\([^)]*\)[^{]*\{", text)
    if not match:
        raise ValueError(f"Missing router function: {name}")
    return balanced(text, match.end() - 1)


def operations(body, module, router):
    if ".nest(" in body or ".route_service(" in body or ".fallback(" in body:
        raise ValueError(f"Review unsupported routing in {module}::{router}")
    rows = []
    calls = list(re.finditer(r'\.route\(\s*"([^"]+)"\s*,', body))
    if body.count(".route(") != len(calls):
        raise ValueError(f"Nonliteral path in {module}::{router}")
    for call in calls:
        expression = balanced(body, body.index("(", call.start()), "(", ")")
        methods = re.findall(
            r"\b(get|post|put|patch|delete|head|options)\(\s*(\w+)\s*\)", expression
        )
        if not methods:
            raise ValueError(f"Unsupported method routing: {expression}")
        for method, handler in methods:
            rows.append(
                {
                    "method": method.upper(),
                    "path": call.group(1),
                    "module": module,
                    "router": router,
                    "handler": handler,
                }
            )
    return rows


def resolve(module, router, seen=None):
    seen = set() if seen is None else seen
    if (module, router) in seen:
        raise ValueError(f"Duplicate/recursive router {module}::{router}")
    seen.add((module, router))
    body = function((API / f"{module.replace('::', '/')}.rs").read_text(), router)
    rows = operations(body, module, router)
    factory = re.search(r'\broutes\("([^"]+)"\)', body)
    if factory:
        template = function(
            (API / f"{module.replace('::', '/')}.rs").read_text(), "routes"
        )
        prefix = factory.group(1)
        template = re.sub(
            r'&format!\("([^"]+)"\)',
            lambda match: json.dumps(
                match.group(1)
                .replace("{prefix}", prefix)
                .replace("{{", "{")
                .replace("}}", "}")
            ),
            template,
        )
        rows.extend(operations(template, module, router))
    for child_module, child_router in REF.findall(body):
        rows.extend(resolve(child_module, child_router, seen))
    if not rows:
        raise ValueError(
            f"No operations discovered in mounted {module}::{router}; review router composition"
        )
    return rows


def api_inventory():
    body = function((API / "lib.rs").read_text(), "identity_router")
    public = body.split("let self_service", 1)[0]
    self_service = body.split("let self_service", 1)[1].split("let realm_core", 1)[0]
    arms = re.search(
        r"DeploymentMode::Managed =>(.*?)DeploymentMode::Standalone =>(.*?)\n    }",
        body,
        re.DOTALL,
    )
    if not arms:
        raise ValueError("Review deployment-mode router composition")
    result = {}
    for mode, arm in zip(("managed", "standalone"), arms.groups()):
        rows = operations(public, "lib", "identity_router")
        for module, router in REF.findall(public + self_service + arm):
            rows.extend(resolve(module, router))
        keys = [(r["method"], r["path"]) for r in rows]
        if len(keys) != len(set(keys)):
            raise ValueError(f"Duplicate mounted operation in {mode}")
        result[mode] = sorted(rows, key=lambda r: (r["path"], r["method"]))
    return result


def journey(path):
    for segment, name in (
        ("clients", "oauth-client-onboarding"),
        ("resources", "resource-scope-management"),
        ("roles", "role-administration"),
        ("resource-sets", "management-authorization"),
        ("groups", "group-administration"),
        ("users", "user-administration"),
    ):
        if segment in path.split("/"):
            return name
    return "navigation-and-authentication"


def ui_inventory():
    # Preserve the captured migration baseline after source retirement and
    # check its replacements against the maintained Start route files.
    baseline = json.loads((OUT / "ui-parity.json").read_text())
    routes = set()
    for path in (ROOT / "apps/auth360-web-old/src/routes").glob("*.tsx"):
        for route in re.findall(r'createFileRoute\(\s*"([^"]+)"', path.read_text()):
            route = re.sub(
                r"\$([A-Za-z_]+)",
                lambda match: (
                    ":" + re.sub(r"(?<!^)([A-Z])", r"_\1", match[1].rstrip("_")).lower()
                ),
                route,
            )
            routes.add(route.rstrip("/") or "/")
    for row in baseline["pages"]:
        if row["replacement"] == "/:..segments":
            continue  # Root notFoundComponent; exercised by browser parity.
        if row["replacement"] not in routes:
            raise SystemExit(f"Missing replacement route: {row['replacement']}")
    auth = (ROOT / "apps/auth360-web-old/src/server/auth.server.tsx").read_text()
    for row in baseline["server_routes"]:
        if f'"{row["path"]}"' not in auth:
            raise SystemExit(f"Missing auth/form route: {row['path']}")
    return baseline


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    outputs = {"api-operations.json": api_inventory(), "ui-parity.json": ui_inventory()}
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():
        path = OUT / name
        encoded = json.dumps(data, indent=2) + "\n"
        if args.check:
            if not path.exists() or path.read_text() != encoded:
                raise SystemExit(
                    f"Stale inventory: {path.relative_to(ROOT)}; run python3 scripts/migration-inventory.py"
                )
        else:
            path.write_text(encoded)
    print(
        f"Inventory {'checked' if args.check else 'generated'}: {len(outputs['ui-parity.json']['pages'])} pages, "
        + ", ".join(
            f"{len(rows)} {mode} API operations"
            for mode, rows in outputs["api-operations.json"].items()
        )
    )


if __name__ == "__main__":
    main()
