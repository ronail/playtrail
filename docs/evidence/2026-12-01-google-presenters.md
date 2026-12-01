# Google presenter allowlist (#18), 2026-12-01

Local only, against the stand-in. Tests ran from a temporary copy of the test
file on port 18787, because another local process held 8787. Not checked with
real Android or iOS ID tokens: what their `azp` holds is still unknown.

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
ok 15 - a listed presenter registers to the same id as web
ok 16 - a service account token cannot register
ok 17 - junk google requests never fetch keys
ok 18 - unfetchable google keys are retryable
ok 19 - google keys are cached for max-age
ok 20 - first upload 201, retry 200, object unchanged
ok 21 - bad signature, altered body, other client's id
ok 22 - missing or non-base64 signature
ok 23 - size limits
ok 24 - streamed oversize body
ok 25 - oversize body is rejected without reading it all
ok 26 - bad paths
ok 27 - cors
ok 28 - an invalid limit override stops before wrangler runs
ok 29 - register is rate limited
ok 30 - upload is rate limited
ok 31 - register limit covers a whole IPv6 /64
ok 32 - register is rate limited for google sign-in too
ok 33 - bad signatures do not use up a client's upload allowance
ok 34 - google sign-in is refused without a client id
ok 35 - an unknown kid refetches the keys, at most once per cooldown
ok 36 - junk kids refetch once per cooldown
# tests 36
# suites 0
# pass 36
# fail 0
# cancelled 0
# skipped 0
# todo 0
# duration_ms 42699.165958
```
