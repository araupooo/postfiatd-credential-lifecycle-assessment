# Postfiatd credential lifecycle safety assessment

Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line citations are at this commit, verified in a local checkout of the pinned commit.

Labels: [source-derived] = read directly from pinned source; [modelled] = deterministic harness model of that source, not a live node run; [unsupported] = not established by this pack.

## Source inventory [source-derived]
- Create `src/xrpld/app/tx/detail/Credentials.cpp#L59-L200`: preflight type/URI length bounds temMALFORMED; preclaim subject tecNO_TARGET, duplicate tecDUPLICATE, expired handling tecEXPIRED, reserve tecINSUFFICIENT_RESERVE, directory tecDIR_FULL.
- Delete `Credentials.cpp#L205-L280`: preflight temMALFORMED/temINVALID_ACCOUNT_ID; preclaim missing tecNO_ENTRY, permission tecNO_PERMISSION (issuer/subject, or anyone once expired).
- Accept `Credentials.cpp#L283-L375`: preflight temINVALID_ACCOUNT_ID/temMALFORMED; preclaim issuer tecNO_ISSUER, missing tecNO_ENTRY, already-accepted tecDUPLICATE; doApply reserve tecINSUFFICIENT_RESERVE and expired-on-accept deletes and returns tecEXPIRED.
- Credential helpers `src/libxrpl/ledger/CredentialHelpers.cpp#L195-L238` validDomain and expiry checks used by permissioned domains/deposit preauth.

## Harness cases [modelled]
Deterministic model in `harness/credential.py`, unedited output in `evidence/harness.log`, fresh-clone transcript in `evidence/transcript.txt`. 24 cases:
create, create-duplicate, accept, accept-duplicate, delete-by-issuer, delete-missing, create-self, create-empty-type, create-long-uri, create-no-target, create-expired, create-insufficient-reserve, accept-expired-deletes, accept-missing, accept-no-issuer, delete-by-subject, delete-third-party-unexpired, delete-third-party-expired, recreate-after-expiry, amendment-gating-modelled, account-deletion-interaction-modelled, resource-exhaustion-10000-credentials, shrunk-manifest, manifest-tamper (full SHA-256 digests printed).

## Findings
1. **HIGH** [source-derived] Acceptance is the consent gate: an unaccepted credential does not count for domain/deposit authorization, and accepting an expired credential deletes it (tecEXPIRED). Remediation: subjects should accept promptly; issuers should set generous expirations.
2. **MEDIUM** [source-derived] Expired credentials are garbage-collectable by anyone, unexpired only by issuer/subject. Remediation: do not treat credential existence as proof without checking expiry and accepted flag.
3. **MEDIUM** [modelled] Reserve is charged on create/accept paths; spam credentials cost the issuer/subject reserve per entry. Remediation: rate-limit issuance; monitor owner counts.
4. **LOW** [source-derived] Type/URI length bounds and self-credential rejection are preflight-cheap. Remediation: none.
5. **INFO** [unsupported] Live featureCredentials activation and credential use in deposit-preauth/domain flows beyond helpers are not measured here.

## Claim-to-evidence index
- Create: [source-derived] Credentials.cpp#L59-L200; cases create, create-duplicate, create-self, create-empty-type, create-long-uri, create-no-target, create-expired, create-insufficient-reserve, recreate-after-expiry.
- Accept: [source-derived] Credentials.cpp#L283-L375; cases accept, accept-duplicate, accept-expired-deletes, accept-missing, accept-no-issuer.
- Delete: [source-derived] Credentials.cpp#L205-L280; cases delete-by-issuer, delete-by-subject, delete-third-party-unexpired, delete-third-party-expired, delete-missing.
- Amendments: [modelled] case amendment-gating-modelled.
- Account deletion: [modelled] case account-deletion-interaction-modelled.
- Resource exhaustion: [modelled] case resource-exhaustion-10000-credentials.
- Manifest guards: [modelled] cases shrunk-manifest, manifest-tamper, full digests in evidence/harness.log.

## Reproduction
`git clone <repo> && cd <repo> && sha256sum -c evidence/SHA256SUMS && bash run_all.sh; echo exit=$?` — see `evidence/transcript.txt`. CI verifies the committed manifest before regeneration. Exit 0, `harness=PASS`.
