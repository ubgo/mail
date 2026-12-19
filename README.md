# ubgo/mail

> **Send email from a Go app over SMTP, with errors a person can read.** One `Message` type, one `Sender` interface, an SMTP sender that every provider accepts, and a local SMTP server for tests.

[![Go Reference](https://pkg.go.dev/badge/github.com/ubgo/mail.svg)](https://pkg.go.dev/github.com/ubgo/mail)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

An app that sends sign-in links, invitations or reports needs three things: a message it can build safely, a way to send it through whatever provider its customer uses, and an answer it can show when the provider says no. This library is those three, on the standard library only.

| Package | What it is |
|---|---|
| `github.com/ubgo/mail` | `Message` (from, to, cc, bcc, reply-to, subject, text, HTML, extra headers), `Bytes` (RFC 5322 with MIME, quoted-printable, encoded non-ASCII), `Sender` and `SenderFunc` |
| `github.com/ubgo/mail/smtp` | `smtp.Sender`: STARTTLS or implicit TLS, PLAIN or LOGIN sign-in, a timeout and the context, `Check` to test settings without sending, and `*smtp.Error` with the step and the server's own reply |
| `github.com/ubgo/mail/smtptest` | A small SMTP server on 127.0.0.1 for tests: STARTTLS or implicit TLS with its own certificate, a username and password, and switches to refuse a sender or a recipient, or never answer |

## Install

```sh
go get github.com/ubgo/mail
```

## Send a message

```go
s, err := smtp.New(smtp.Config{
	Host:     "smtp.example.com",
	Port:     587, // STARTTLS; 465 picks implicit TLS
	Username: "app@example.com",
	Password: password,
})
if err != nil {
	return err // a missing host, a bad port, plain text to another machine
}
err = s.Send(ctx, mail.Message{
	From:    mail.Address{Name: "Acme", Email: "no-reply@example.com"},
	To:      []mail.Address{{Email: "alice@example.com"}},
	Subject: "Your sign-in link",
	Text:    "Open this link to sign in: https://app.example.com/l/abc",
})
```

## Show what the provider said

Every refusal is an `*smtp.Error`: the step (`connect`, `tls`, `auth`, `sender`, `recipient`, `data`), the server's reply code and its own words, and the recipient when one was refused.

```go
var e *smtp.Error
if errors.As(err, &e) {
	// e.Stage == smtp.StageAuth, e.Code == 535,
	// e.Reply == "5.7.8 Username and Password not accepted"
	show(e.Error()) // "smtp: auth: 535 5.7.8 Username and Password not accepted"
}
```

`e.Temporary()` is true for a 4xx reply, which a provider may accept later. The password never appears in an error.

## Test settings without sending

`Check` connects, protects the connection and signs in, then quits: what a settings page's "Test" button needs.

```go
if err := s.Check(ctx); err != nil {
	show(err.Error())
}
```

## Test your own code

```go
srv := smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: "u", Password: "p"})
s, _ := smtp.New(smtp.Config{Host: srv.Host(), Port: srv.Port(), Username: "u", Password: "p", TLSConfig: srv.ClientTLS()})
// ... the code under test sends through s ...
msgs := srv.Messages() // From, To, Data, TLS, Authenticated
```

`RefuseSender`, `RefuseRecipients` and a wrong password make it answer as a provider does; `Hang` makes a host that never replies.

## What is checked for you

- A message with no sender or recipient, an address that is not exactly one mailbox, or a line break in any header value (which would let a value add a `Bcc:`) is refused before a connection is opened (`mail.ErrHeaderInjection`, `ErrBadAddress`).
- STARTTLS is required on a StartTLS connection: a server that does not offer it is refused before the password is sent (`smtp.ErrNoStartTLS`). The server's certificate is verified for the host.
- An unprotected connection (`Security: smtp.Plain`) is allowed only to this machine, unless `AllowPlainText` says so.
- A send never takes longer than `Timeout` (30 seconds by default) or the context.

More: [the guide](docs/guide.md) (every setting, providers, errors, what is deliberately left out).

## License

Apache-2.0. See [LICENSE](LICENSE).
