# Changelog

## v0.1.1 (2026-12-19)

Use case: an app whose admin types the SMTP host in a settings page must not let that host point at the app's own network (a cloud's metadata address, a database on a private address). The app already has a guard that refuses such addresses after name resolution; the sender needs a way to connect through it.

- `smtp.Config.Dial`: opens the TCP connection (nil is a `net.Dialer`); TLS, implicit or STARTTLS, runs on top, and the certificate is still checked for `Host`. A refused dial is a `connect` step error. Test: `TestConfig_Dial`.

## v0.1.0 (2026-12-19)

Use case: an app that runs in its customer's own cloud sends its own mail (sign-in links, invitations, a test message from a settings page) through whatever provider that customer uses. Every provider offers SMTP, so one SMTP sender covers them all; what was missing was a small, safe one whose refusals a non-technical admin can read, and a way to test it without a mail account.

- `mail`: `Message`, `Address`, `Bytes` (RFC 5322 with MIME: quoted-printable UTF-8 text and HTML as `multipart/alternative`, encoded non-ASCII subjects and names, Date and Message-ID), `Check` (refuses no sender, no recipient, an address that is not one mailbox and any header injection), `Sender` and `SenderFunc`.
- `smtp`: `Sender` with STARTTLS (required when chosen) or implicit TLS, PLAIN or LOGIN, a timeout and the context, `Check` for a settings test, and `*Error` with the step and the server's own reply.
- `smtptest`: a local SMTP server for tests (TLS of its own, a sign-in, refusals, a host that never answers).
- Tests run every step against `smtptest`, with the race detector; the STARTTLS requirement and the plain-text rule are break-verified.
