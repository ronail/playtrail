# Google sign-in review follow-ups, 2026-11-29

Local only, against the stand-in. Tests ran from a temporary copy of the test
file on port 8791, because another local process held 8787.

## Unknown `kid` refetches the keys

Before the fix:

```
not ok 34 - an unknown kid refetches the keys, at most once per cooldown
    after the cooldown
# pass 33
# fail 1
```

Review then found that a failed refetch answered 401 to the next request. The
test was extended and failed (`expected: 503`, `actual: 401`) before the fix.

## `GOOGLE_BASE` only on this machine

A value that is not `localhost`, `127.0.0.1` or `[::1]` is ignored. The refusal
was checked by reading the code only: the harness has no non-loopback route to
the stand-in. The suite shows a loopback value still works.

## Tests for checks that already held

Each passed when added. With its check removed or moved, each failed alone
(`# pass 33`, `# fail 1`):

| Change to the code | Failing test |
|---|---|
| Drop the unset `GOOGLE_CLIENT_ID` guard | google sign-in is refused without a client id |
| Move the upload limit before the signature check | bad signatures do not use up a client's upload allowance |
| Register limit only on non-Google requests | register is rate limited for google sign-in too |

## Final run

```
npm run check: tsc --noEmit, no errors
# tests 35
# pass 35
# fail 0
```

Not tested: a real key rotation by Google, concurrent requests during a refetch,
and a deployment.
