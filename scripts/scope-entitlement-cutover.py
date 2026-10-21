#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["psycopg[binary]==3.2.13"]
# ///
"""Reviewed operator-only scope model migration; report is strictly read-only."""

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

# Explicit public columns only. Never read credentials, verifiers or session handles.
CONFIG = {
    "realms": "id,slug,status,config_revision,scope_authorization_model",
    "resource_servers": "id,slug,name,audience,status,config_revision",
    "scopes": "id,resource_server_id,name,description",
    "realm_permissions": "code,description",
    "realm_roles": "id,code,name,revision",
    "realm_role_permission_mappings": "id,realm_role_id,permission_code",
    "realm_role_scope_mappings": "realm_role_id,scope_id",
    "realm_users": "id,status",
    "realm_groups": "id,status",
    "realm_user_role_mappings": "id,realm_user_id,realm_role_id,revoked_at",
    "realm_group_role_mappings": "id,realm_group_id,realm_role_id,revoked_at",
    "realm_group_user_mappings": "id,realm_group_id,realm_user_id",
    "client_scope_mappings": "id,client_id,scope_id",
    "client_user_mappings": "id,client_id,realm_user_id,revoked_at",
    "client_group_mappings": "id,client_id,realm_group_id,revoked_at",
    "oauth_clients": "id,status,client_type,grant_types,config_revision,require_pkce,require_dpop",
}
ASSIGNMENTS = (
    "realm_user_role_mappings",
    "realm_group_role_mappings",
    "realm_group_user_mappings",
)


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def configuration(cur, realm):
    result = {}
    for table, columns in CONFIG.items():
        key = "id" if table == "realms" else "realm_id"
        query = sql.SQL("SELECT {} FROM {} WHERE {}=%s").format(
            sql.SQL(columns), sql.Identifier(table), sql.Identifier(key)
        )
        cur.execute(query, (realm,))
        result[table] = sorted(
            cur.fetchall(), key=lambda row: json.dumps(row, sort_keys=True, default=str)
        )
    if not result["realms"]:
        raise ValueError("Realm unavailable")
    return result


def assignments(config):
    # Preserve relationship identity and endpoints; ordinary lifecycle state is separate.
    return {
        table: [
            {key: value for key, value in row.items() if key != "revoked_at"}
            for row in config[table]
        ]
        for table in ASSIGNMENTS
    }


def validate_manifest(manifest, config):
    errors = []
    resources = {row["id"] for row in config["resource_servers"]}
    scopes = {row["id"] for row in config["scopes"]}
    permissions = {row["code"] for row in config["realm_permissions"]}
    slugs, mappings = {}, {}
    for row in manifest.get("resource_slugs", []):
        resource, slug = row.get("resource_server_id"), row.get("slug")
        if resource in slugs or resource not in resources:
            errors.append("duplicate or unknown Resource Server reference")
        if not isinstance(slug, str) or not re.fullmatch(
            r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", slug
        ):
            errors.append("invalid Resource Server slug")
        slugs[resource] = slug
    if set(slugs) != resources or len(set(slugs.values())) != len(slugs):
        errors.append("unresolved Resource Servers or duplicate slugs")
    for resource in config["resource_servers"]:
        if (
            resource["slug"] is not None
            and slugs.get(resource["id"]) != resource["slug"]
        ):
            errors.append("existing Resource Server slug is immutable")
    for row in manifest.get("permission_scopes", []):
        permission, ids = row.get("permission_code"), row.get("scope_ids", [])
        if permission in mappings or permission not in permissions:
            errors.append("duplicate or unknown legacy permission")
        if (
            not isinstance(ids, list)
            or not ids
            or any(not isinstance(i, str) for i in ids)
        ):
            errors.append("permission mappings must contain scope IDs")
            continue
        if len(ids) != len(set(ids)) or not set(ids) <= scopes:
            errors.append("duplicate, foreign or missing scope reference")
        mappings[permission] = ids
    if set(mappings) != permissions:
        errors.append("unresolved legacy permissions (including unused permissions)")
    roles = {row["id"]: set() for row in config["realm_roles"]}
    for row in config["realm_role_permission_mappings"]:
        roles[row["realm_role_id"]].update(mappings.get(row["permission_code"], []))
    for row in config["realm_role_scope_mappings"]:
        roles[row["realm_role_id"]].add(row["scope_id"])
    if any(not ids or len(ids) > 100 for ids in roles.values()):
        errors.append("resulting Roles must contain 1-100 scopes")
    return (
        sorted(set(errors)),
        slugs,
        {role: sorted(ids) for role, ids in roles.items()},
    )


def report(cur, manifest):
    config = configuration(cur, manifest["realm_id"])
    errors, slugs, roles = validate_manifest(manifest, config)
    used = {row["permission_code"] for row in config["realm_role_permission_mappings"]}
    return config, {
        "realm_id": manifest["realm_id"],
        "configuration_digest": digest(config),
        "errors": errors,
        "resource_slugs": slugs,
        "role_scope_preview": roles,
        "unused_permissions": sorted(
            row["code"]
            for row in config["realm_permissions"]
            if row["code"] not in used
        ),
        "assignment_counts": {table: len(config[table]) for table in ASSIGNMENTS},
    }


def apply(cur, manifest):
    realm, fingerprint = manifest["realm_id"], digest(manifest)
    cur.execute("SELECT id FROM realms WHERE id=%s FOR UPDATE", (realm,))
    if not cur.fetchone():
        raise ValueError("Realm unavailable")
    cur.execute(
        "SELECT manifest_digest FROM scope_model_cutovers WHERE realm_id=%s", (realm,)
    )
    previous = cur.fetchone()
    if previous:
        if previous["manifest_digest"] != fingerprint:
            raise ValueError("Realm already activated with a different manifest")
        return {"status": "already_applied", "realm_id": realm}
    config, preview = report(cur, manifest)
    if config["realms"][0]["scope_authorization_model"] != "pending":
        raise ValueError("Realm is not pending cutover")
    if preview["errors"]:
        raise ValueError("; ".join(preview["errors"]))
    if manifest.get("configuration_digest") != preview["configuration_digest"]:
        raise ValueError(
            "stale or missing configuration digest; generate and review a new report"
        )
    for resource, slug in preview["resource_slugs"].items():
        cur.execute(
            "UPDATE resource_servers SET slug=%s WHERE realm_id=%s AND id=%s",
            (slug, realm, resource),
        )
    for role, ids in preview["role_scope_preview"].items():
        cur.execute(
            "DELETE FROM realm_role_scope_mappings WHERE realm_id=%s AND realm_role_id=%s",
            (realm, role),
        )
        for scope in ids:
            cur.execute(
                "INSERT INTO realm_role_scope_mappings(realm_id,realm_role_id,scope_id) VALUES(%s,%s,%s)",
                (realm, role, scope),
            )
        cur.execute(
            "UPDATE realm_roles SET revision=revision+1,updated_at=NOW() WHERE realm_id=%s AND id=%s",
            (realm, role),
        )
    cur.execute(
        "UPDATE authorization_interactions SET stage='denied',consumed_at=NOW() WHERE realm_id=%s AND consumed_at IS NULL",
        (realm,),
    )
    cur.execute(
        "UPDATE authorization_codes SET consumed_at=NOW() WHERE realm_id=%s AND consumed_at IS NULL",
        (realm,),
    )
    cur.execute(
        "UPDATE consent_decisions SET revoked_at=NOW() WHERE realm_id=%s AND revoked_at IS NULL",
        (realm,),
    )
    cur.execute(
        "UPDATE refresh_families SET status='revoked',revoked_at=NOW(),revocation_reason='administrative' WHERE realm_id=%s AND status='active'",
        (realm,),
    )
    cur.execute(
        "UPDATE issued_tokens SET revoked_at=NOW() WHERE realm_id=%s AND revoked_at IS NULL",
        (realm,),
    )
    cur.execute(
        "INSERT INTO scope_model_cutovers(realm_id,manifest_digest,configuration_digest,assignment_snapshot) VALUES(%s,%s,%s,%s)",
        (
            realm,
            fingerprint,
            preview["configuration_digest"],
            Jsonb(assignments(config)),
        ),
    )
    cur.execute(
        "INSERT INTO plane_audit_events(id,plane,event_type,outcome,target_kind,target_id,target_realm_id,metadata) VALUES(%s,'management','scope_model.activated','succeeded','realm',%s,%s,%s)",
        (
            f"pae_{uuid.uuid4().hex}",
            realm,
            realm,
            Jsonb({"reason": "reviewed_scope_entitlement_cutover"}),
        ),
    )
    cur.execute(
        "UPDATE realms SET scope_authorization_model='active',config_revision=config_revision+1 WHERE id=%s",
        (realm,),
    )
    return {"status": "activated", "realm_id": realm, "manifest_digest": fingerprint}


def finalize(cur):
    cur.execute(
        "LOCK TABLE realms,resource_servers,realm_roles,realm_role_scope_mappings,realm_user_role_mappings,realm_group_role_mappings,realm_group_user_mappings IN ACCESS EXCLUSIVE MODE"
    )
    cur.execute("SELECT 1 FROM scope_model_finalizations WHERE version=1")
    if cur.fetchone():
        return {"status": "already_finalized"}
    cur.execute("SELECT 1 FROM realms WHERE scope_authorization_model!='active'")
    if cur.fetchone():
        raise ValueError("all Realms must complete cutover first")
    cur.execute("SELECT realm_id,assignment_snapshot FROM scope_model_cutovers")
    for cutover in cur.fetchall():
        config = configuration(cur, cutover["realm_id"])
        preserved = cutover["assignment_snapshot"]
        # Subsequent legitimate assignments are allowed; original relationship IDs remain.
        if any(
            not {digest(row) for row in preserved[table]}
            <= {digest(row) for row in assignments(config)[table]}
            for table in ASSIGNMENTS
        ):
            raise ValueError("preserved assignment verification failed")
    cur.execute(
        Path(__file__)
        .with_name("sql")
        .joinpath("20261021000003_finalize_scope_entitlements.sql")
        .read_text()
    )
    return {"status": "finalized"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["report", "apply", "finalize"])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--maintenance-confirmed", action="store_true")
    parser.add_argument("--verifiers-updated", action="store_true")
    args = parser.parse_args()
    if args.command != "report" and not (
        args.maintenance_confirmed and args.verifiers_updated
    ):
        parser.error(
            "mutations require --maintenance-confirmed and --verifiers-updated"
        )
    if args.command != "finalize" and args.manifest is None:
        parser.error("report/apply require --manifest")
    manifest = json.loads(args.manifest.read_text()) if args.manifest else None
    try:
        with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row) as conn:
            if args.command == "report":
                conn.execute(
                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
                )
            with conn.cursor() as cur:
                if args.command == "report":
                    result = report(cur, manifest)[1]
                elif args.command == "apply":
                    result = apply(cur, manifest)
                else:
                    result = finalize(cur)
        print(json.dumps(result, indent=2, default=str))
    except (ValueError, KeyError, psycopg.Error) as error:
        # Database exceptions may include queries/values; never print connection or SQL internals.
        message = (
            str(error)
            if isinstance(error, ValueError)
            else "database/configuration operation failed; no changes committed"
        )
        print(message, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
