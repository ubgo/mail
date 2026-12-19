# Guide

## Settings (`smtp.Config`)

| Field | What it does | Default |
|---|---|---|
| `Host` | The provider's SMTP host (`smtp.example.com`) | required |
| `Port` | 587 for STARTTLS, 465 for implicit TLS, 25 for a relay | required |
| `Username`, `Password` | The sign-in; empty `Username` sends without signing in | none |
| `Security` | `smtp.StartTLS`, `smtp.ImplicitTLS` or `smtp.Plain` | `ImplicitTLS` on port 465, else `StartTLS` |
| `Timeout` | Bounds one whole send or check; the context's deadline wins when sooner | 30 seconds (`smtp.DefaultTimeout`) |
| `TLSConfig` | Used for the handshake (a private root, a client certificate) | the system's roots, `ServerName` = `Host`, TLS 1.2 or newer |
| `LocalName` | The name sent with `EHLO` | `localhost` |
| `Dial` | Opens the TCP connection: route it through a guard that refuses private and cloud-metadata addresses when a user types the host, a proxy, or a test stand-in; TLS runs on top | a `net.Dialer` |
| `AllowPlainText` | Allows `Plain` to a host that is not this machine. It sends the password unprotected | off |

## Providers

Every common provider offers SMTP with STARTTLS on 587 and implicit TLS on 465. The username is usually the account or an API key's name, and the password an app password or the key itself; the provider's own page says which. Before a provider sends from a domain it needs that domain's DNS records (SPF and DKIM): the provider's setup page lists them.

## Errors

| Step (`Stage`) | What happened | Example reply |
|---|---|---|
| `connect` | No connection, no greeting, or the timeout passed | (none: `context deadline exceeded`) |
| `tls` | STARTTLS not offered, or the certificate could not be verified | (none) |
| `auth` | The server refused the sign-in, or offers none this sender knows | `535 5.7.8 Username and Password not accepted` |
| `sender` | The account may not send from this address | `550 5.7.1 Sender address rejected` |
| `recipient` | A recipient was refused (`Recipient` names it); nothing is sent to the others | `550 5.1.1 User unknown` |
| `data` | The message was refused at the end | `554 5.7.1 Message rejected` |

`Code` and `Reply` are the server's; `Code` is 0 when it gave none. `Temporary()` is a 4xx reply.

## Deliberately left out

- Attachments and inline images: none of this library's users needs them yet; a `Message` field for them can be added without breaking anything.
- Connection reuse: each send opens its own connection, which is simple and safe for the low volume of an app's own mail (sign-in links, invitations, reports). Bulk mail belongs to a provider's API.
- CRAM-MD5 and XOAUTH2: PLAIN and LOGIN cover every provider's SMTP today; an OAuth sign-in is a separate `smtp.Auth`.
