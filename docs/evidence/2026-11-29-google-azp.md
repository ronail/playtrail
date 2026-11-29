# Refuse service-account Google ID tokens, 2026-11-29

Found by review: `aud` alone does not prove a token came from the web sign-in,
because a service account can mint one with any `aud`. Its `azp` is its own ID.

Local only, against the stand-in. Test added before the fix:

```
not ok 14 - bad google tokens are refused
    service account
# pass 28
# fail 1
```

After requiring `azp` to equal `GOOGLE_CLIENT_ID`:

```
npm run check: tsc --noEmit, no errors
# tests 29
# pass 29
# fail 0
```

Tests ran from a temporary copy of the test file on port 8791, because another
local process held 8787.

A real web sign-in token's `azp` equals the client ID: checked by hand on
2026-11-29 from the `localhost` page, which compared `azp` with `aud` and
printed `yes`. The person who signed in reported it; output was not captured.

Not tested before merge: a real service-account token, and the fix on a
deployment (see below).

A named regression test was added afterwards, `a service account token cannot
register`. With the `azp` line removed from `src/proof.ts`:

```
not ok 14 - bad google tokens are refused (no azp)
not ok 15 - a service account token cannot register
# tests 30
# pass 28
# fail 2
```

With the fix:

```
# tests 30
# pass 30
# fail 0
```

## On the deployment, after merge

2026-11-29, a real Google account from the `localhost` page, against the
deployed fix. Printed output, `client_id` redacted:

```
token azp equals client ID: yes (expect yes)
register: 200 (expect 200)
client_id: <redacted>
same client_id as last time: yes
upload: 201 (expect 201)
same upload again: 200 (expect 200)
```

Still not tested: a real service-account token.
