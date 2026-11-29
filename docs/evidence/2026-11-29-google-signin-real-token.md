# Google sign-in with a real token, 2026-11-29

Run by hand against the deployment, from a throwaway browser page on
`http://localhost:8000` (not in this repository) using Google Identity Services.

The first attempt was refused by Google, before any request to Playtrail:
`no registered origin`, `Error 401: invalid_client`. The OAuth web client needs
the page's origin under Authorized JavaScript origins.

A later attempt worked. The person who signed in confirmed these expected
results; the page's printed output was not captured:

| Check | Expected and confirmed |
|---|---|
| Register with the Google ID token | 200 |
| Upload a batch with the returned key | 201 |
| Same upload again | 200 |
| Reload, sign in again | same `client_id` |

Not tested: a Godot web export, a game's HTTPS origin, and whether Google ever
returns a token issued more than 300 s earlier.
