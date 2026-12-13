# Local shared UI artifact

Auth360 consumes `accord360-ui-0.7.0-833854b318cd.tgz` as a file dependency of
both web apps, `packages/identity-core-ui` and `packages/auth360-ui-localization`. Both UI Dockerfiles copy this archive before
their frozen dependency install. Builds require no sibling checkout or publication.

Source: sibling `accord360-ui` local release build, SHA-256

```text
833854b318cd0e2a801ffd150dc1a5197a6ac420744cc07afb138740d4e01717
```

The archive contains the MIT LICENSE and THIRD_PARTY_NOTICES.md. The web apps use its header actions, language switcher, Motion sequence, fonts, responsive layout and palette. Auth360 owns language
catalogs, preference handling, cookies, origins and authorization.

When updating the library, copy its newly verified versioned archive here, update
the dependency/Docker copy paths as needed, refresh the pinned lockfile, build both
UIs and run the production browser checks. Do not publish implicitly.
