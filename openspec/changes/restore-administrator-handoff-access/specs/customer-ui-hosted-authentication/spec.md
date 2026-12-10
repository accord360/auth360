## ADDED Requirements

### Requirement: Verified administrator recovery guidance
Administrator recovery SHALL explain email verification and offline operator fallback without revealing account existence. Active administrators who never rotated their initial password SHALL be eligible for the existing administrator-specific proof flow. Platform workspace membership SHALL confer neither credential-reset authority nor a product session.

#### Scenario: Recovery before initial rotation
- **WHEN** an active bootstrap administrator completes a valid recovery proof with a fresh password
- **THEN** the fresh credential replaces the initial one, rotation is satisfied, older sessions and proofs are invalidated, and a separate administrator sign-in is required

#### Scenario: Delivery unavailable
- **WHEN** recovery email is not delivered or the administrator cannot access that inbox
- **THEN** the form and acknowledgment explain contacting this server’s operator for verified offline recovery without asserting account existence

#### Scenario: Native recovery form
- **WHEN** an administrator opens recovery
- **THEN** the localized native form accepts their administrator identifier and offers return to administrator sign-in, preserving CSRF and sealed proof handling
