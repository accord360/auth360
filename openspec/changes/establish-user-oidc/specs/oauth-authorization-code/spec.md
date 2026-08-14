## ADDED Requirements

### Requirement: Keep operator and User authorization profiles separate
The authorization server SHALL distinguish the existing control-plane Operator profile from the Realm User profile by subject type, Session type, Client eligibility, audience, permission source, token representation, and enabled capabilities.

#### Scenario: Console Client authenticates an Operator
- **WHEN** the registered admin-console Client uses the existing operator flow
- **THEN** Auth360 issues only operator management authority bound to Operator Sessions and current management authorization

#### Scenario: Application Client authenticates a User
- **WHEN** an eligible application Client uses the general-user flow
- **THEN** Auth360 issues only Realm User grants and tokens bound to User Sessions and Resource Server audiences

#### Scenario: Profile inputs are crossed
- **WHEN** a User Session, application Client, or Resource Server audience is presented to the operator profile, or an Operator Session is presented to the User profile
- **THEN** the request fails closed without translating one identity boundary into the other

