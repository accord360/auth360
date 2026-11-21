#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["psycopg[binary]==3.2.13"]
# ///
"""Cutover regression tests. Creates/drops only random isolated fixture databases."""

import copy
import importlib.util
import os
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "cutover", Path(__file__).with_name("scope-entitlement-cutover.py")
)
cutover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cutover)


class CutoverTests(unittest.TestCase):
    def setUp(self):
        self.admin = os.environ["DATABASE_URL"]
        self.database = "auth360_scope_fixture_" + uuid.uuid4().hex
        with psycopg.connect(self.admin, autocommit=True) as conn:
            conn.execute(
                sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.database))
            )
        self.addCleanup(self.drop_database)
        config = conninfo_to_dict(self.admin)
        config["dbname"] = self.database
        self.conn = psycopg.connect(make_conninfo(**config), row_factory=dict_row)
        self.addCleanup(self.conn.close)
        with self.conn.cursor() as cur:
            for path in sorted((ROOT / "apps/auth360-api-old/migrations").glob("*.sql")):
                cur.execute(path.read_text())
            cur.execute("""
                INSERT INTO users(id,display_name,status) VALUES('usr_owner','Owner','active');
                INSERT INTO realms(id,slug,name,issuer,security_config,scope_authorization_model)
                    VALUES('rlm_a','a','A','https://example.test/a','{}','pending');
                INSERT INTO resource_servers(id,realm_id,name,audience) VALUES('res_a','rlm_a','API','https://api.example.test');
                INSERT INTO scopes(id,realm_id,resource_server_id,name,description) VALUES('scp_read','rlm_a','res_a','read','Read'),('scp_write','rlm_a','res_a','write','Write');
                INSERT INTO realm_permissions(realm_id,code) VALUES('rlm_a','api:read');
                INSERT INTO realm_roles(id,realm_id,code,name,created_by_user_id) VALUES('rrol_reader','rlm_a','reader','Reader','usr_owner');
                INSERT INTO realm_role_permission_mappings(id,realm_id,realm_role_id,permission_code) VALUES('rrpm_reader','rlm_a','rrol_reader','api:read');
                INSERT INTO realm_users(id,realm_id,display_name,status) VALUES('rusr_a','rlm_a','User','active');
                INSERT INTO realm_user_role_mappings(id,realm_id,realm_role_id,realm_user_id,created_by_user_id) VALUES('rurm_a','rlm_a','rrol_reader','rusr_a','usr_owner');
                INSERT INTO realm_groups(id,realm_id,name,slug,status,created_by_user_id) VALUES('rgrp_a','rlm_a','Group','group','active','usr_owner');
                INSERT INTO realm_group_user_mappings(id,realm_id,realm_group_id,realm_user_id,created_by_user_id) VALUES('rgum_a','rlm_a','rgrp_a','rusr_a','usr_owner');
                INSERT INTO realm_group_role_mappings(id,realm_id,realm_group_id,realm_role_id,created_by_user_id) VALUES('rgrm_a','rlm_a','rgrp_a','rrol_reader','usr_owner');
            """)
        self.conn.commit()
        self.manifest = {
            "realm_id": "rlm_a",
            "resource_slugs": [{"resource_server_id": "res_a", "slug": "billing"}],
            "permission_scopes": [
                {"permission_code": "api:read", "scope_ids": ["scp_read"]}
            ],
        }
        with self.conn.cursor() as cur:
            self.manifest["configuration_digest"] = cutover.report(cur, self.manifest)[
                1
            ]["configuration_digest"]
        self.conn.commit()

    def drop_database(self):
        with psycopg.connect(self.admin, autocommit=True) as conn:
            conn.execute(
                sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                    sql.Identifier(self.database)
                )
            )

    def test_read_only_report_never_infers_mapping(self):
        self.conn.execute("SET TRANSACTION READ ONLY")
        candidate = copy.deepcopy(self.manifest)
        candidate["permission_scopes"] = []
        with self.conn.cursor() as cur:
            config, report = cutover.report(cur, candidate)
            self.assertTrue(report["errors"])
            self.assertEqual(report["role_scope_preview"], {"rrol_reader": []})
            self.assertEqual(config["realm_role_scope_mappings"], [])
            cur.execute("SELECT slug FROM resource_servers WHERE id='res_a'")
            self.assertIsNone(cur.fetchone()["slug"])

    def test_explicit_mapping_preserves_assignments_and_is_idempotent(self):
        with self.conn.cursor() as cur:
            result = cutover.apply(cur, self.manifest)
            self.assertEqual(result["status"], "activated")
            cur.execute("SELECT scope_id FROM realm_role_scope_mappings")
            self.assertEqual(cur.fetchall(), [{"scope_id": "scp_read"}])
            cur.execute(
                "SELECT id,realm_user_id,realm_role_id FROM realm_user_role_mappings"
            )
            self.assertEqual(
                cur.fetchall(),
                [
                    {
                        "id": "rurm_a",
                        "realm_user_id": "rusr_a",
                        "realm_role_id": "rrol_reader",
                    }
                ],
            )
            self.assertEqual(
                cutover.apply(cur, self.manifest)["status"], "already_applied"
            )
            changed = copy.deepcopy(self.manifest)
            changed["permission_scopes"][0]["scope_ids"] = ["scp_write"]
            with self.assertRaisesRegex(ValueError, "different manifest"):
                cutover.apply(cur, changed)

    def test_stale_digest_cannot_change_membership(self):
        with self.conn.cursor() as cur:
            cur.execute(
                "UPDATE realm_roles SET revision=revision+1 WHERE id='rrol_reader'"
            )
            with self.assertRaisesRegex(ValueError, "stale"):
                cutover.apply(cur, self.manifest)
            cur.execute("SELECT count(*) AS count FROM realm_role_scope_mappings")
            self.assertEqual(cur.fetchone()["count"], 0)

    def test_invalid_references_and_duplicate_scope_ids_are_blocked(self):
        with self.conn.cursor() as cur:
            for ids in [[], ["scp_read", "scp_read"], ["scp_foreign"], ["openid"]]:
                candidate = copy.deepcopy(self.manifest)
                candidate["permission_scopes"][0]["scope_ids"] = ids
                with self.assertRaises(ValueError):
                    cutover.apply(cur, candidate)
            cur.execute("SELECT scope_authorization_model FROM realms WHERE id='rlm_a'")
            self.assertEqual(cur.fetchone()["scope_authorization_model"], "pending")

    def test_oversized_role_and_unused_permission_block_cutover(self):
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO realm_permissions(realm_id,code) VALUES('rlm_a','unused:read')"
            )
            self.assertTrue(cutover.report(cur, self.manifest)[1]["errors"])
            cur.execute("DELETE FROM realm_permissions WHERE code='unused:read'")
            for index in range(101):
                cur.execute(
                    "INSERT INTO scopes(id,realm_id,resource_server_id,name,description) VALUES(%s,'rlm_a','res_a',%s,'Read')",
                    (f"scp_extra_{index}", f"read-{index}"),
                )
            candidate = copy.deepcopy(self.manifest)
            candidate["permission_scopes"][0]["scope_ids"] = [
                f"scp_extra_{index}" for index in range(101)
            ]
            self.assertIn(
                "resulting Roles must contain 1-100 scopes",
                cutover.report(cur, candidate)[1]["errors"],
            )

    def test_foreign_scope_and_duplicate_slugs_are_not_mapped(self):
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO realms(id,slug,name,issuer,security_config) VALUES('rlm_foreign','foreign','Foreign','https://foreign.test','{}')"
            )
            cur.execute(
                "INSERT INTO resource_servers(id,realm_id,name,audience,slug) VALUES('res_foreign','rlm_foreign','Foreign','https://foreign-api.test','foreign')"
            )
            cur.execute(
                "INSERT INTO scopes(id,realm_id,resource_server_id,name,description) VALUES('scp_foreign','rlm_foreign','res_foreign','read','Read')"
            )
            candidate = copy.deepcopy(self.manifest)
            candidate["permission_scopes"][0]["scope_ids"] = ["scp_foreign"]
            self.assertTrue(cutover.report(cur, candidate)[1]["errors"])
            cur.execute(
                "INSERT INTO resource_servers(id,realm_id,name,audience) VALUES('res_second','rlm_a','Second','https://second.test')"
            )
            candidate = copy.deepcopy(self.manifest)
            candidate["resource_slugs"].append(
                {"resource_server_id": "res_second", "slug": "billing"}
            )
            self.assertIn(
                "unresolved Resource Servers or duplicate slugs",
                cutover.report(cur, candidate)[1]["errors"],
            )

    def test_activation_invalidates_old_grants_but_preserves_login(self):
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types,require_pkce)
                    VALUES('cli_old','rlm_a','Old Client','public','none',ARRAY['authorization_code','refresh_token'],TRUE);
                INSERT INTO realm_user_sessions(id,realm_id,realm_user_id,handle_verifier,authentication_method,security_revision,expires_at)
                    VALUES('russ_old','rlm_a','rusr_a',decode(repeat('01',32),'hex'),'password',1,NOW()+INTERVAL '1 hour');
                INSERT INTO authorization_interactions(id,realm_id,client_id,handle_verifier,redirect_uri,requested_scope,client_state,code_challenge,code_challenge_method,stage,expires_at)
                    VALUES('aix_old','rlm_a','cli_old',decode(repeat('02',32),'hex'),'https://client.example.test/callback','api:read','state',repeat('a',43),'S256','awaiting_login',NOW()+INTERVAL '10 minutes');
                INSERT INTO authorization_codes(id,realm_id,client_id,realm_user_id,realm_user_session_id,code_verifier_digest,redirect_uri,code_challenge,code_challenge_method,scopes,expires_at)
                    VALUES('azc_old','rlm_a','cli_old','rusr_a','russ_old',decode(repeat('03',32),'hex'),'https://client.example.test/callback',repeat('a',43),'S256',ARRAY['api:read'],NOW()+INTERVAL '10 minutes');
                INSERT INTO consent_decisions(id,realm_id,client_id,realm_user_id,decision,scopes)
                    VALUES('cnd_old','rlm_a','cli_old','rusr_a','approve',ARRAY['api:read']);
                INSERT INTO refresh_families(id,realm_id,client_id,realm_user_id,realm_user_session_id,scopes,status)
                    VALUES('rtf_old','rlm_a','cli_old','rusr_a','russ_old',ARRAY['api:read'],'active');
                INSERT INTO issued_tokens(id,realm_id,client_id,realm_user_id,grant_type,scopes,refresh_family_id,access_token_expires_at)
                    VALUES('itk_old','rlm_a','cli_old','rusr_a','authorization_code',ARRAY['api:read'],'rtf_old',NOW()+INTERVAL '1 hour');
            """)
            self.manifest["configuration_digest"] = cutover.report(cur, self.manifest)[
                1
            ]["configuration_digest"]
            cutover.apply(cur, self.manifest)
            cur.execute(
                "SELECT stage,consumed_at FROM authorization_interactions WHERE id='aix_old'"
            )
            interaction = cur.fetchone()
            self.assertEqual(interaction["stage"], "denied")
            self.assertIsNotNone(interaction["consumed_at"])
            for table in ["authorization_codes", "consent_decisions", "issued_tokens"]:
                column = (
                    "consumed_at" if table == "authorization_codes" else "revoked_at"
                )
                cur.execute(
                    sql.SQL("SELECT {} AS ended FROM {}").format(
                        sql.Identifier(column), sql.Identifier(table)
                    )
                )
                self.assertIsNotNone(cur.fetchone()["ended"])
            cur.execute("SELECT status FROM refresh_families WHERE id='rtf_old'")
            self.assertEqual(cur.fetchone()["status"], "revoked")
            cur.execute(
                "SELECT revoked_at FROM realm_user_sessions WHERE id='russ_old'"
            )
            self.assertIsNone(cur.fetchone()["revoked_at"])

    def test_transaction_failure_rolls_back_activation(self):
        self.conn.commit()
        with (
            self.assertRaises(RuntimeError),
            self.conn.transaction(),
            self.conn.cursor() as cur,
        ):
            cutover.apply(cur, self.manifest)
            raise RuntimeError("fixture failure")
        with self.conn.cursor() as cur:
            cur.execute("SELECT slug FROM resource_servers WHERE id='res_a'")
            self.assertIsNone(cur.fetchone()["slug"])
            cur.execute("SELECT count(*) AS count FROM scope_model_cutovers")
            self.assertEqual(cur.fetchone()["count"], 0)

    def test_finalize_requires_complete_cutover_and_preserves_ids(self):
        with self.conn.cursor() as cur:
            with self.assertRaisesRegex(ValueError, "all Realms"):
                cutover.finalize(cur)
            cutover.apply(cur, self.manifest)
            self.assertEqual(cutover.finalize(cur)["status"], "finalized")
            self.assertEqual(cutover.finalize(cur)["status"], "already_finalized")
            cur.execute("SELECT to_regclass('realm_permissions') AS table_name")
            self.assertIsNone(cur.fetchone()["table_name"])
            cur.execute("SELECT id FROM realm_user_role_mappings")
            self.assertEqual(cur.fetchall(), [{"id": "rurm_a"}])


if __name__ == "__main__":
    unittest.main()
