## 1. Optional Salesforce authorization slice

- [x] 1.1 Add validated optional Salesforce connector/origin configuration and service/pending OAuth routing without Gmail/Calendar fallthrough; verify absent, partial, invalid-domain, duplicate-connector and configured cases with tests.
- [x] 1.2 Add trusted Connect Salesforce, canonical identity scope request and same-customer/task single-use callback support; verify allow/deny, stale/replayed callback, expired/revoked grants and unchanged Google flows.

## 2. Minimal provider check

- [x] 2.1 Implement the no-argument identity check using current broker access and the fixed configured Salesforce userinfo endpoint; test bounded account/organization projection, rejected redirects, timeout, malformed response, wrong permission and no credential leakage.
- [x] 2.2 Integrate explicit Salesforce check intent, optional model tool and readable chat result/error; test original-query automatic answer, current-approval reuse, unsupported CRM operation and available composer after failure.

## 3. Setup and live acceptance

- [x] 3.1 Update setup and example environment documentation for identity-only Salesforce scope allowance, optional configuration and ten-minute agent approval; verify documented commands and no secrets in files.
- [x] 3.2 Run Ruff, ty and the complete Sales Genie suite plus built/browser integration appropriate to the slice; record actual results separately from live-provider evidence and validate OpenSpec strictly.
- [x] 3.3 Configure the authorized existing Salesforce catalog and Sales Genie agent binding through revision-checked management operations, preserving credentials; deploy the example, complete customer Salesforce/agent consent, and verify the original basic check answers with account/organization metadata and attributable broker delivery without a CRM read/write.
