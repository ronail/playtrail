# Per-action visibility, claim and release (#15), 2026-12-01

Local only. Tests ran from a temporary copy of the test file on port 18787,
because another local process held 8787. Not tested against a deployment.
The column upgrade for rooms made before this change is checked by reading the code only.

```
$ npm run check
> tsc --noEmit

ok 1 - register response is not cacheable
ok 2 - plain HTTP is refused
ok 3 - register returns id and key
ok 4 - register without a proof is refused
ok 5 - bad build proof is refused
ok 6 - challenge has the expected shape
ok 7 - a challenge is not a client key
ok 8 - play token registers
ok 9 - bad verdicts are refused
ok 10 - bad play requests never reach Google
ok 11 - google failure is retryable
ok 12 - a bad google token is refused
ok 13 - google sign-in registers, and the same account keeps its id
ok 14 - bad google tokens are refused
ok 15 - a service account token cannot register
ok 16 - junk google requests never fetch keys
ok 17 - unfetchable google keys are retryable
ok 18 - google keys are cached for max-age
ok 19 - first upload 201, retry 200, object unchanged
ok 20 - bad signature, altered body, other client's id
ok 21 - missing or non-base64 signature
ok 22 - size limits
ok 23 - streamed oversize body
ok 24 - oversize body is rejected without reading it all
ok 25 - bad paths
ok 26 - cors
ok 27 - room actions are numbered, retries and stale submits are told apart
ok 28 - parallel submits on the same seq: one lands, the rest are stale
ok 29 - an X-By header from the client is ignored
ok 30 - room read returns actions oldest first, with by and at set by the server
ok 31 - bad room bodies are refused, and by and at cannot be set
ok 32 - private actions: the owner sees them, others get them stripped without a seq gap
ok 33 - the caller cannot claim to be someone else for visibility
ok 34 - retry and stale responses never carry private data
ok 35 - claim: private is released after the wait, only to release.to, and only if the owner stays quiet
ok 36 - bad visibility fields are refused
ok 37 - room calls need a valid signature
ok 38 - room ids must be 22 to 64 word characters
ok 39 - room body size limit
ok 40 - cors preflight allows GET and X-Client
ok 41 - an invalid limit override stops before wrangler runs
ok 42 - register is rate limited
ok 43 - upload is rate limited
ok 44 - register limit covers a whole IPv6 /64
ok 45 - register is rate limited for google sign-in too
ok 46 - room appends and reads are rate limited separately
ok 47 - bad room signatures do not use up a client's allowance
ok 48 - bad signatures do not use up a client's upload allowance
ok 49 - google sign-in is refused without a client id
ok 50 - an unknown kid refetches the keys, at most once per cooldown
ok 51 - junk kids refetch once per cooldown
# tests 51
# suites 0
# pass 51
# fail 0
# cancelled 0
# skipped 0
# todo 0
# duration_ms 48224.145208
```

## After merging claude/room-actions (rooms on R2)

#15 was re-implemented on the R2 functions (ADR-0007). The column upgrade above no longer
applies: there are no columns. A claim is checked with `head` of the claimed key. Same
method as above: temporary copy of the test file on port 18787, local only.

```
$ npm run check
> tsc --noEmit

$ node --test api18787.test.mjs
# tests 51
# suites 0
# pass 51
# fail 0
# cancelled 0
# skipped 0
# todo 0
```
