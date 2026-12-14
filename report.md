# Postfiatd credential lifecycle and authorization assessment

Pinned postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
[source]/[modelled] labels.

## Inventory [source]

| Element | Evidence |
|---|---|
| Subject required / must exist | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Credentials.cpp#L64-L66 |
| Expiration in past rejected | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Credentials.cpp#L122-L135 |
| Subject/issuer recorded on credential | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Credentials.cpp#L149-L150 |
| Accepted flag set (self-issue path) | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Credentials.cpp#L173 |

## Harness [modelled]

Accept, expired reject, unauthorized accept/delete reject, issuer
delete, self-issued auto-accept, shrunk-manifest abort,
manifest-tamper abort, full digests.

## Findings

1. **MEDIUM** [modelled] Unaccepted credentials still occupy
   owner reserve until deleted/expired; spam issuance griefs issuer.
2. **LOW** [source] Past expiration rejected at create
   (Credentials.cpp#L122-L135).
3. **LOW** [modelled] Consumers must check accepted flag +
   expiration at use time, not only existence.

Remediation: check accepted+expiry in authorization paths, monitor
credential expiry, clean up stale credentials.

Claim index: inventory→permalinks, cases→evidence/harness.log,
digests→evidence/SHA256SUMS verified in CI before regeneration.
