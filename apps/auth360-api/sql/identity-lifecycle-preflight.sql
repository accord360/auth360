SELECT 'interaction_session_context'::text AS relationship, count(*)::bigint AS invalid_rows
FROM authorization_interactions a
WHERE a.realm_user_session_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM realm_user_sessions s WHERE (s.realm_id,s.realm_user_id,s.id)=(a.realm_id,a.realm_user_id,a.realm_user_session_id))
UNION ALL SELECT 'code_session_context',count(*) FROM authorization_codes a WHERE NOT EXISTS
 (SELECT 1 FROM realm_user_sessions s WHERE (s.realm_id,s.realm_user_id,s.id)=(a.realm_id,a.realm_user_id,a.realm_user_session_id))
UNION ALL SELECT 'family_session_context',count(*) FROM refresh_families f WHERE NOT EXISTS
 (SELECT 1 FROM realm_user_sessions s WHERE (s.realm_id,s.realm_user_id,s.id)=(f.realm_id,f.realm_user_id,f.realm_user_session_id))
UNION ALL SELECT 'refresh_family_context',count(*) FROM refresh_tokens t WHERE NOT EXISTS
 (SELECT 1 FROM refresh_families f WHERE (f.realm_id,f.id)=(t.realm_id,t.family_id))
UNION ALL SELECT 'refresh_successor_context',count(*) FROM refresh_tokens t WHERE t.replaced_by_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM refresh_tokens n WHERE (n.realm_id,n.family_id,n.id)=(t.realm_id,t.family_id,t.replaced_by_id))
UNION ALL SELECT 'issued_key_context',count(*) FROM issued_tokens t WHERE t.signing_key_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM signing_keys k WHERE (k.realm_id,k.id)=(t.realm_id,t.signing_key_id))
UNION ALL SELECT 'issued_family_context',count(*) FROM issued_tokens t WHERE t.refresh_family_id IS NOT NULL AND NOT EXISTS
 (SELECT 1 FROM refresh_families f WHERE (f.realm_id,f.client_id,f.realm_user_id,f.id)=(t.realm_id,t.client_id,t.realm_user_id,t.refresh_family_id))
