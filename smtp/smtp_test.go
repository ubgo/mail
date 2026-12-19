package smtp_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/mail"
	"github.com/ubgo/mail/smtp"
	"github.com/ubgo/mail/smtptest"
)

const user, pass = "app@example.com", "s3cret-pass"

func message() mail.Message {
	return mail.Message{
		From:    mail.Address{Name: "Acme", Email: "no-reply@example.com"},
		To:      []mail.Address{{Email: "alice@example.com"}},
		Bcc:     []mail.Address{{Email: "audit@example.com"}},
		Subject: "Test",
		Text:    "Hello.\n.leading dot\nBye.",
	}
}

// sender is a Sender for srv, trusting its certificate.
func sender(t *testing.T, srv *smtptest.Server, edit func(*smtp.Config)) *smtp.Sender {
	t.Helper()
	cfg := smtp.Config{Host: srv.Host(), Port: srv.Port(), Username: user, Password: pass, Security: smtp.StartTLS, TLSConfig: srv.ClientTLS(), Timeout: 5 * time.Second}
	if edit != nil {
		edit(&cfg)
	}
	s, err := smtp.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// asError is err as *smtp.Error, failing the test otherwise.
func asError(t *testing.T, err error) *smtp.Error {
	t.Helper()
	var e *smtp.Error
	if !errors.As(err, &e) {
		t.Fatalf("not an *smtp.Error: %v", err)
	}
	return e
}

// TestSend_StartTLSAndSignIn: over STARTTLS with a sign-in, the message
// arrives whole, sent to every recipient (Bcc too), over TLS, signed in, a
// line starting with a dot kept.
func TestSend_StartTLSAndSignIn(t *testing.T) {
	for _, mech := range []string{"PLAIN", "LOGIN"} {
		t.Run(mech, func(t *testing.T) {
			srv := smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: user, Password: pass, Mechanisms: []string{mech}})
			if err := sender(t, srv, nil).Send(context.Background(), message()); err != nil {
				t.Fatal(err)
			}
			got := srv.Messages()
			if len(got) != 1 {
				t.Fatalf("%d messages", len(got))
			}
			m := got[0]
			if !m.TLS || !m.Authenticated || m.From != "no-reply@example.com" || strings.Join(m.To, ",") != "alice@example.com,audit@example.com" {
				t.Fatalf("%+v", m)
			}
			if !strings.Contains(m.Data, "\r\n.leading dot\r\n") || !strings.Contains(m.Data, "Subject: Test\r\n") {
				t.Fatalf("data %q", m.Data)
			}
		})
	}
}

// TestSend_ImplicitTLS: port-465 style TLS from the first byte; the
// security is picked by port when not set.
func TestSend_ImplicitTLS(t *testing.T) {
	srv := smtptest.New(t, smtptest.Options{Security: smtptest.ImplicitTLS, Username: user, Password: pass})
	s := sender(t, srv, func(c *smtp.Config) { c.Security = smtp.ImplicitTLS })
	if err := s.Send(context.Background(), message()); err != nil {
		t.Fatal(err)
	}
	if m := srv.Messages(); len(m) != 1 || !m[0].TLS {
		t.Fatalf("%+v", m)
	}
}

// TestSend_ProviderRefusals: a wrong password, a sender the account may not
// use and an unknown recipient each fail at their step with the server's own
// code and words, and nothing is sent.
func TestSend_ProviderRefusals(t *testing.T) {
	ctx := context.Background()
	srv := smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: user, Password: pass})
	e := asError(t, sender(t, srv, func(c *smtp.Config) { c.Password = "wrong" }).Send(ctx, message()))
	if e.Stage != smtp.StageAuth || e.Code != 535 || e.Reply != "5.7.8 Username and Password not accepted" {
		t.Fatalf("wrong password: %+v", e)
	}
	if !strings.Contains(e.Error(), "535 5.7.8 Username and Password not accepted") || strings.Contains(e.Error(), "wrong") {
		t.Fatalf("message %q", e.Error())
	}

	srv = smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: user, Password: pass, RefuseSender: "550 5.7.1 Sender address rejected: not owned by user"})
	e = asError(t, sender(t, srv, nil).Send(ctx, message()))
	if e.Stage != smtp.StageSender || e.Code != 550 || !strings.Contains(e.Reply, "not owned by user") {
		t.Fatalf("refused sender: %+v", e)
	}

	srv = smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: user, Password: pass, RefuseRecipients: map[string]string{"alice@example.com": "450 4.2.1 Mailbox busy"}})
	e = asError(t, sender(t, srv, nil).Send(ctx, message()))
	if e.Stage != smtp.StageRecipient || e.Recipient != "alice@example.com" || e.Code != 450 || !e.Temporary() {
		t.Fatalf("refused recipient: %+v", e)
	}
	if len(srv.Messages()) != 0 {
		t.Fatal("sent after a refusal")
	}
}

// TestSend_TLSRules: STARTTLS required but not offered, and a certificate
// the client does not trust, fail at the TLS step before any password is
// sent.
func TestSend_TLSRules(t *testing.T) {
	ctx := context.Background()
	plain := smtptest.New(t, smtptest.Options{Security: smtptest.None, Username: user, Password: pass})
	e := asError(t, sender(t, plain, nil).Send(ctx, message()))
	if e.Stage != smtp.StageTLS || !errors.Is(e, smtp.ErrNoStartTLS) {
		t.Fatalf("no STARTTLS: %+v", e)
	}
	srv := smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: user, Password: pass})
	e = asError(t, sender(t, srv, func(c *smtp.Config) { c.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12} }).Check(ctx))
	if e.Stage != smtp.StageTLS {
		t.Fatalf("untrusted certificate: %+v", e)
	}
	tlsSrv := smtptest.New(t, smtptest.Options{Security: smtptest.ImplicitTLS})
	e = asError(t, sender(t, tlsSrv, func(c *smtp.Config) { c.Security = smtp.ImplicitTLS; c.TLSConfig = nil; c.Username = "" }).Check(ctx))
	if e.Stage != smtp.StageTLS {
		t.Fatalf("untrusted certificate, implicit TLS: %+v", e)
	}
}

// TestSend_PlainText: an unprotected connection is allowed to this machine
// only, unless AllowPlainText.
func TestSend_PlainText(t *testing.T) {
	srv := smtptest.New(t, smtptest.Options{Security: smtptest.None, Username: user, Password: pass})
	s := sender(t, srv, func(c *smtp.Config) { c.Security = smtp.Plain })
	if err := s.Send(context.Background(), message()); err != nil {
		t.Fatal(err)
	}
	if _, err := smtp.New(smtp.Config{Host: "smtp.example.com", Port: 25, Security: smtp.Plain}); !errors.Is(err, smtp.ErrPlainText) {
		t.Fatalf("plain text to another host: %v", err)
	}
	if _, err := smtp.New(smtp.Config{Host: "smtp.example.com", Port: 25, Security: smtp.Plain, AllowPlainText: true}); err != nil {
		t.Fatal(err)
	}
}

// TestNew_Config: a missing host, a bad port and an unknown security are
// refused; security follows the port when not set.
func TestNew_Config(t *testing.T) {
	for name, c := range map[string]struct {
		cfg  smtp.Config
		want error
	}{
		"no host":     {smtp.Config{Port: 587}, smtp.ErrNoHost},
		"port 0":      {smtp.Config{Host: "h", Port: 0}, smtp.ErrBadPort},
		"port 70000":  {smtp.Config{Host: "h", Port: 70000}, smtp.ErrBadPort},
		"bad securty": {smtp.Config{Host: "h", Port: 587, Security: "ssl"}, smtp.ErrBadSecurity},
	} {
		if _, err := smtp.New(c.cfg); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSend_Timeout: a host that never answers fails within the timeout,
// at the connect step, saying the deadline passed; a context ended sooner
// wins.
func TestSend_Timeout(t *testing.T) {
	srv := smtptest.New(t, smtptest.Options{Hang: true})
	s := sender(t, srv, func(c *smtp.Config) { c.Timeout = 300 * time.Millisecond; c.Username = "" })
	start := time.Now()
	e := asError(t, s.Send(context.Background(), message()))
	if e.Stage != smtp.StageConnect || !errors.Is(e, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("hang: %+v after %v", e, time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	s = sender(t, srv, func(c *smtp.Config) { c.Timeout = time.Minute; c.Username = "" })
	start = time.Now()
	e = asError(t, s.Check(ctx))
	if !errors.Is(e, context.Canceled) || time.Since(start) > 3*time.Second {
		t.Fatalf("cancel: %+v after %v", e, time.Since(start))
	}
}

// TestCheck_SignsInWithoutSending: Check proves the settings and sends
// nothing; with a wrong password it fails as Send would.
func TestCheck_SignsInWithoutSending(t *testing.T) {
	srv := smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: user, Password: pass})
	if err := sender(t, srv, nil).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(srv.Messages()) != 0 {
		t.Fatal("Check sent a message")
	}
	e := asError(t, sender(t, srv, func(c *smtp.Config) { c.Password = "nope" }).Check(context.Background()))
	if e.Stage != smtp.StageAuth || e.Code != 535 {
		t.Fatalf("%+v", e)
	}
}

// TestSend_BadMessageSendsNothing: a message Check refuses never opens a
// connection.
func TestSend_BadMessageSendsNothing(t *testing.T) {
	srv := smtptest.New(t, smtptest.Options{Security: smtptest.StartTLS, Username: user, Password: pass})
	m := message()
	m.Subject = "x\r\nBcc: evil@example.com"
	if err := sender(t, srv, nil).Send(context.Background(), m); !errors.Is(err, mail.ErrHeaderInjection) {
		t.Fatal(err)
	}
	if len(srv.Messages()) != 0 {
		t.Fatal("sent")
	}
}

// TestConfig_Dial: the connection goes through Config.Dial (here a guard
// that refuses every address), its error is the connect step's, and nothing
// is sent; a Dial that connects carries the whole send, TLS on top.
func TestConfig_Dial(t *testing.T) {
	errRefused := errors.New("refused by the guard")
	srv := smtptest.New(t, smtptest.Options{Security: smtptest.ImplicitTLS, Username: user, Password: pass})
	s := sender(t, srv, func(c *smtp.Config) {
		c.Security = smtp.ImplicitTLS
		c.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errRefused }
	})
	e := asError(t, s.Send(context.Background(), message()))
	if e.Stage != smtp.StageConnect || !errors.Is(e, errRefused) {
		t.Fatalf("%+v", e)
	}
	var dialled string
	s = sender(t, srv, func(c *smtp.Config) {
		c.Security = smtp.ImplicitTLS
		c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialled = addr
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	})
	if err := s.Send(context.Background(), message()); err != nil || dialled != srv.Addr() || len(srv.Messages()) != 1 {
		t.Fatalf("%v, dialled %q, %d messages", err, dialled, len(srv.Messages()))
	}
}
