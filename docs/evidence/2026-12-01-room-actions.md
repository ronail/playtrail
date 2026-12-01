# Room actions (#14), 2026-12-01

Local only (`wrangler dev`, SQLite Durable Object). Tests ran from a temporary
copy of the test file on port 18787, because another local process held 8787.
Not yet tested against a deployment.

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
ok 32 - room calls need a valid signature
ok 33 - room ids must be 22 to 64 word characters
ok 34 - room body size limit
ok 35 - cors preflight allows GET and X-Client
ok 36 - an invalid limit override stops before wrangler runs
ok 37 - register is rate limited
ok 38 - upload is rate limited
ok 39 - register limit covers a whole IPv6 /64
ok 40 - register is rate limited for google sign-in too
ok 41 - room appends and reads are rate limited separately
ok 42 - bad room signatures do not use up a client's allowance
ok 43 - bad signatures do not use up a client's upload allowance
ok 44 - google sign-in is refused without a client id
ok 45 - an unknown kid refetches the keys, at most once per cooldown
ok 46 - junk kids refetch once per cooldown
# tests 46
# suites 0
# pass 46
# fail 0
# cancelled 0
# skipped 0
# todo 0
# duration_ms 43593.5075
```

## Server-issued room IDs (after review)

```
ok 27 - room actions are numbered, retries and stale submits are told apart
ok 30 - room read returns actions oldest first, with by and at set by the server
ok 31 - bad room bodies are refused, and by and at cannot be set
ok 32 - room calls need a valid signature
ok 33 - only server-issued room ids are rooms
ok 34 - room body size limit
ok 41 - room appends and reads are rate limited separately
ok 42 - bad room signatures do not use up a client's allowance
# tests 46
# suites 0
# pass 46
# fail 0
# cancelled 0
# skipped 0
# todo 0
# duration_ms 43370.36925
```

## Rooms moved from a Durable Object to R2

`test/api.test.mjs` is unchanged (run on port 18787 because 8787 was in use); `npm run check` passes.

```
# tests 46
# pass 46
# fail 0
```
