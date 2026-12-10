## Context
Audit API rows expose action, actor_id, target_id, plane and occurred_at_seconds. The table currently selects created_at.

## Goals / Non-Goals
Show accurate audit evidence with localized viewer timestamps. Preserve backend filtering, pagination, authorization and nullable actor. No data migration or timestamp storage change.

## Decisions
Use the existing table and ViewerInstant component, retaining its neutral SSR output and browser IANA zone. Use localized attribution-plane names with a raw fallback for unknown future values. Show absent actor/target as the existing em dash. Retain current imports.

## Risks / Trade-offs
Wider tables use the existing horizontal scroll. No new runtime dependency. Upgrade only the pinned UI image, preserve other service pins and data volumes.

## Validation
Test actual API-shaped rows, missing actor, timestamp markup and translated plane labels; typecheck/build; inspect populated signed-in local audit route after UI-only upgrade.
