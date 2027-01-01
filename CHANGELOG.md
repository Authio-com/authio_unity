# Changelog

## [0.2.0] — 2027-01-01

### Security

- Magic-link `token` and legacy `access_token` callbacks are accepted only when they match a pending sign-in saved by this app (`client_state_nonce`). Links that this app did not start are rejected before any network request.
