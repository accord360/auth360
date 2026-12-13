# Local shared UI artifact

Auth360 consumes `accord360-ui-0.7.0.tgz` as a file dependency of
`packages/auth360-ui-localization`. Both UI Dockerfiles copy this archive before
their frozen dependency install. Builds require no sibling checkout or publication.

Source: sibling `accord360-ui` local release build, SHA-256

```text
d2ec4e153ccf0de7352420a08a3a2d135296c7146a2766ea202b0f93771fd824
```

The archive contains the MIT LICENSE and THIRD_PARTY_NOTICES.md. The web apps use its language switcher, Motion sequence, fonts, responsive layout and palette. Auth360 owns language
catalogs, preference handling, cookies, origins and authorization.

When updating the library, copy its newly verified versioned archive here, update
the dependency/Docker copy paths as needed, refresh the pinned lockfile, build both
UIs and run the production browser checks. Do not publish implicitly.
