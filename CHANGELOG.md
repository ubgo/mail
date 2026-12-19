# Changelog

## v0.1.0 (2026-12-19)

Use case: an app that runs in its customer's own cloud sends its own mail (sign-in links, invitations, a test message from a settings page) through whatever provider that customer uses. Every provider offers SMTP, so one SMTP sender covers them all; what was missing was a small, safe one whose refusals a non-technical admin can read, and a way to test it without a mail account.

- `mail`: `Message`, `Address`, `Bytes` (RFC 5322 with MIME: quoted-printable UTF-8 text and HTML as `multipart/alternative`, encoded non-ASCII subjects and names, Date and Message-ID), `Check` (refuses no sender, no recipient, an address that is not one mailbox and any header injection), `Sender` and `SenderFunc`.
- `smtp`: `Sender` with STARTTLS (required when chosen) or implicit TLS, PLAIN or LOGIN, a timeout and the context, `Check` for a settings test, and `*Error` with the step and the server's own reply.
- `smtptest`: a local SMTP server for tests (TLS of its own, a sign-in, refusals, a host that never answers).
- Tests run every step against `smtptest`, with the race detector; the STARTTLS requirement and the plain-text rule are break-verified.
