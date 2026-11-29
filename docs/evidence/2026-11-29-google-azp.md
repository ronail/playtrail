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

Not tested: a real service-account token, and a real web sign-in token's `azp`.
If the latter is not the client ID, every sign-in gets 401, so check it before
merging.
