## ADDED Requirements

### Requirement: Administrator continuation after handoff
The handoff page SHALL offer the intended administrator this server’s independent sign-in and verified recovery entry points using trusted deployment metadata. It SHALL preserve one-time password consumption and explain offline operator assistance without conferring product authority.

#### Scenario: Interrupted handoff with saved password
- **WHEN** the password was revealed and setup was interrupted
- **THEN** sign-in leads to the same server and existing required rotation remains enforced

#### Scenario: Unavailable password
- **WHEN** the handoff was consumed or expired
- **THEN** no password is redisplayed or regenerated and Recover administrator access leads to the server’s independent recovery form

#### Scenario: Missing or invalid address
- **WHEN** trusted server address metadata is unavailable or invalid
- **THEN** no guessed administrator link is rendered and refresh/operator guidance is shown
