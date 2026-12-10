# Local shared UI artifact

Auth360 consumes `accord360-ui-0.5.0.tgz` as a file dependency of
`packages/auth360-ui-localization`. Both UI Dockerfiles copy this archive before
their frozen dependency install. Builds require no sibling checkout or publication.

Source: the local `/Users/akshaypc/Developer/accord360-ui` checkout's verified
`artifacts/accord360-ui-0.5.0.tgz`, supplied by the separate shared UI change on
2026-12-10. SHA-256:

```text
c37f85907c685e53b596e761371aa171a94b9f35717e1164b1440bb8a9f5577b
```

The archive contains the MIT LICENSE and THIRD_PARTY_NOTICES.md. Only its
LanguageSwitcher and shared stylesheet are adopted here. Auth360 owns language
catalogs, preference handling, cookies, origins and authorization.

When updating the library, copy its newly verified versioned archive here, update
the dependency/Docker copy paths as needed, refresh the pinned lockfile, build both
UIs and run the production browser checks. Do not publish implicitly.
