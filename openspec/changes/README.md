# Auth360 changes

Use `openspec list` for the current active change inventory and
`openspec list --specs` for accepted capabilities. Archived changes are retained
under [archive](archive). Planning completion does not mean implementation is complete.

No active changes remain as of 2026-11-14.

| Recently archived change | Scope |
| --- | --- |
| [Shared-core passkeys](archive/2026-11-14-add-shared-core-passkeys/proposal.md) | Password-free Customer Identity signup, existing-user enrollment, hosted sign-in, management and secure recovery; shared mechanisms first |
| [Directory Authentication methods](archive/2026-11-14-add-directory-authentication-methods/proposal.md) | Dedicated directory admin page, independent password/passkey allowance, existing safe policy preview/apply and coherent hosted methods; linked passkey follow-up |

The previous 2026-10-21 roadmap listed proposals that are no longer active,
including `add-passkeys-and-mfa`. Those missing links are not prerequisites or
authorization to implement TOTP/SMS. Delivered behavior is recorded in accepted
specifications and archived changes. This passkey change does not include general MFA.

Read each change's proposal, design, spec deltas and tasks before implementation.
Use `openspec status --change <name>` and `openspec validate <name> --strict`.
Only mark tasks complete after their stated validation; preserve unimplemented
work and do not archive until implementation and acceptance are complete.
