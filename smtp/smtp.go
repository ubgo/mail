// Package smtp sends mail.Message over SMTP: one connection per message,
// protected with STARTTLS or implicit TLS, signed in with PLAIN or LOGIN,
// bounded by the context and a timeout. Every provider that offers SMTP
// (Google Workspace, Microsoft 365, Amazon SES, Postmark, SendGrid, Mailgun
// and the others) is reached the same way.
//
// A refusal is an *Error that says at which step it happened and carries
// the server's own reply ("535 5.7.8 Username and Password not accepted"),
// so an app can show a person exactly what their provider said. Check signs
// in without sending, for a settings page's "test" button.
//
// It uses the standard library's net/smtp for the protocol and adds what an
// app needs around it: a dial that follows the context, deadlines, the LOGIN
// mechanism, TLS rules and typed errors.
package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/ubgo/mail"
)

// Security is how the connection to the server is protected.
type Security string

// The ways a connection can be protected.
const (
	// StartTLS connects in plain text and upgrades with STARTTLS before
	// anything else is sent; a server that does not offer it is refused.
	// The usual port 587 (and 25).
	StartTLS Security = "starttls"
	// ImplicitTLS speaks TLS from the first byte. The usual port 465.
	ImplicitTLS Security = "tls"
	// Plain sends everything, the password included, unprotected. Only for
	// a server on the same machine (a loopback address); refused for any
	// other host unless Config.AllowPlainText.
	Plain Security = "none"
)

// DefaultTimeout bounds one whole send (connect, TLS, sign-in, message)
// when Config.Timeout is zero.
const DefaultTimeout = 30 * time.Second

// Config is where and how to send. Host and Port are required.
type Config struct {
	Host string
	Port int
	// Username and Password sign in; an empty Username sends without
	// signing in (a relay that trusts the network).
	Username, Password string
	// Security is how the connection is protected; empty picks by port:
	// ImplicitTLS on 465, StartTLS on any other.
	Security Security
	// Timeout bounds one send or check; zero is DefaultTimeout. The
	// context's own deadline wins when it is sooner.
	Timeout time.Duration
	// TLSConfig is used for the TLS handshake; nil verifies the server's
	// certificate for Host with the system's roots. Its ServerName, when
	// empty, is Host.
	TLSConfig *tls.Config
	// LocalName is the name sent with EHLO; empty is "localhost".
	LocalName string
	// AllowPlainText allows Security Plain to a host that is not a
	// loopback address. It sends the password unprotected: only for a
	// network you control.
	AllowPlainText bool
	// Dial opens the TCP connection; nil is a net.Dialer. Set it to route
	// the connection through a guard (one that refuses private and
	// cloud-metadata addresses when the host is typed by a user), a proxy,
	// or a test's stand-in. TLS, implicit or STARTTLS, runs on top of what
	// it returns, so the certificate is still checked for Host.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// The refusals of a configuration.
var (
	ErrNoHost         = errors.New("smtp: no host")
	ErrBadPort        = errors.New("smtp: the port must be 1 to 65535")
	ErrBadSecurity    = errors.New("smtp: security must be starttls, tls or none")
	ErrPlainText      = errors.New("smtp: an unprotected connection is allowed only to this machine (set AllowPlainText to send a password in plain text over the network)")
	ErrNoStartTLS     = errors.New("smtp: the server does not offer STARTTLS")
	ErrNoAuthMethod   = errors.New("smtp: the server offers no sign-in method this sender knows (PLAIN or LOGIN)")
	ErrAuthNotOffered = errors.New("smtp: the server offers no sign-in, but a username is set")
)

// Sender sends messages with one configuration. It is safe for concurrent
// use: each send has its own connection.
type Sender struct {
	cfg Config
}

// New checks the configuration and returns a Sender.
func New(cfg Config) (*Sender, error) {
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Host == "" {
		return nil, ErrNoHost
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, ErrBadPort
	}
	if cfg.Security == "" {
		cfg.Security = StartTLS
		if cfg.Port == 465 {
			cfg.Security = ImplicitTLS
		}
	}
	switch cfg.Security {
	case StartTLS, ImplicitTLS:
	case Plain:
		if !cfg.AllowPlainText && !isLoopback(cfg.Host) {
			return nil, ErrPlainText
		}
	default:
		return nil, ErrBadSecurity
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.LocalName == "" {
		cfg.LocalName = "localhost"
	}
	return &Sender{cfg: cfg}, nil
}

// isLoopback reports a loopback IP address or the name localhost.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Stage is the step of a send that failed.
type Stage string

// The steps of a send.
const (
	StageConnect   Stage = "connect"
	StageTLS       Stage = "tls"
	StageAuth      Stage = "auth"
	StageSender    Stage = "sender"
	StageRecipient Stage = "recipient"
	StageData      Stage = "data"
)

// Error is a failed send or check: the step, the server's reply code and
// text when it answered one (Code 0 when it did not: no connection, a
// timeout, a TLS failure), and the underlying error.
type Error struct {
	Stage Stage
	// Code is the server's reply code (535, 550); 0 when it gave none.
	Code int
	// Reply is the server's own text, without the code ("5.7.8 Username
	// and Password not accepted"); empty when it gave none.
	Reply string
	// Recipient is the address a StageRecipient refusal was about.
	Recipient string
	Err       error
}

// Error says the step and what the server said, or what went wrong.
func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("smtp: " + string(e.Stage))
	if e.Recipient != "" {
		b.WriteString(" " + e.Recipient)
	}
	if e.Code != 0 {
		b.WriteString(": " + strconv.Itoa(e.Code) + " " + e.Reply)
	} else if e.Err != nil {
		b.WriteString(": " + e.Err.Error())
	}
	return b.String()
}

// Unwrap is the underlying error.
func (e *Error) Unwrap() error { return e.Err }

// Temporary reports a 4xx reply: the server may accept it later.
func (e *Error) Temporary() bool { return e.Code >= 400 && e.Code < 500 }

// fail wraps err at stage, reading the server's reply out of it.
func fail(stage Stage, err error) *Error {
	e := &Error{Stage: stage, Err: err}
	var te *textproto.Error
	if errors.As(err, &te) {
		e.Code, e.Reply = te.Code, te.Msg
	}
	return e
}

// Send sends m: a connection, TLS, the sign-in, the sender, each recipient
// and the message, then QUIT. A refused recipient fails the whole send
// (the message is not sent to the others).
func (s *Sender) Send(ctx context.Context, m mail.Message) error {
	data, err := m.Bytes()
	if err != nil {
		return err
	}
	return s.session(ctx, func(c *smtp.Client) error {
		if err := c.Mail(m.From.Email); err != nil {
			return fail(StageSender, err)
		}
		for _, to := range m.Recipients() {
			if err := c.Rcpt(to); err != nil {
				e := fail(StageRecipient, err)
				e.Recipient = to
				return e
			}
		}
		w, err := c.Data()
		if err != nil {
			return fail(StageData, err)
		}
		if _, err := w.Write(data); err != nil {
			return fail(StageData, err)
		}
		if err := w.Close(); err != nil {
			return fail(StageData, err)
		}
		return nil
	})
}

// Check connects, protects the connection and signs in, then quits without
// sending: whether the settings work, for a settings page's test.
func (s *Sender) Check(ctx context.Context) error {
	return s.session(ctx, func(*smtp.Client) error { return nil })
}

// session runs fn on a connected, protected, signed-in client and quits.
func (s *Sender) session(ctx context.Context, fn func(*smtp.Client) error) error {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	tlsConf := s.tlsConfig()
	dial := s.cfg.Dial
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return fail(StageConnect, ctxErr(ctx, err))
	}
	if s.cfg.Security == ImplicitTLS {
		tc := tls.Client(conn, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fail(StageTLS, ctxErr(ctx, err))
		}
		conn = tc
	}
	// Every read and write stops at the deadline, and at once when the
	// context ends.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	c, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fail(StageConnect, ctxErr(ctx, err))
	}
	defer func() { _ = c.Close() }()
	if err := c.Hello(s.cfg.LocalName); err != nil {
		return fail(StageConnect, ctxErr(ctx, err))
	}
	if s.cfg.Security == StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail(StageTLS, ErrNoStartTLS)
		}
		if err := c.StartTLS(tlsConf); err != nil {
			return fail(StageTLS, ctxErr(ctx, err))
		}
	}
	if s.cfg.Username != "" {
		a, err := s.auth(c)
		if err != nil {
			return fail(StageAuth, err)
		}
		if err := c.Auth(a); err != nil {
			return fail(StageAuth, ctxErr(ctx, err))
		}
	}
	if err := fn(c); err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == 0 {
			e.Err = ctxErr(ctx, e.Err)
		}
		return err
	}
	if err := c.Quit(); err != nil {
		// The message was accepted at the end of DATA; a failed QUIT
		// changes nothing for it.
		return nil
	}
	return nil
}

// tlsConfig is the configuration's TLS settings with ServerName filled.
func (s *Sender) tlsConfig() *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.cfg.TLSConfig != nil {
		c = s.cfg.TLSConfig.Clone()
	}
	if c.ServerName == "" {
		c.ServerName = s.cfg.Host
	}
	return c
}

// ctxErr says the context ended (deadline or cancel) instead of the I/O
// error its deadline caused.
func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w (%v)", ctx.Err(), err)
	}
	return err
}

// auth picks the sign-in mechanism the server offers: PLAIN, else LOGIN.
// Both send the password itself, so the connection is protected first
// (StartTLS or ImplicitTLS), or the host is this machine.
func (s *Sender) auth(c *smtp.Client) (smtp.Auth, error) {
	ok, offered := c.Extension("AUTH")
	if !ok {
		return nil, ErrAuthNotOffered
	}
	mechs := strings.Fields(strings.ToUpper(offered))
	has := func(m string) bool {
		for _, x := range mechs {
			if x == m {
				return true
			}
		}
		return false
	}
	switch {
	case has("PLAIN"):
		return plainAuth{user: s.cfg.Username, pass: s.cfg.Password}, nil
	case has("LOGIN"):
		return &loginAuth{user: s.cfg.Username, pass: s.cfg.Password}, nil
	}
	return nil, ErrNoAuthMethod
}

// plainAuth is AUTH PLAIN. The standard library's PlainAuth refuses an
// unprotected connection to any host but localhost by name; the Sender
// already decided that (New), so this one sends on the connection it is
// given.
type plainAuth struct{ user, pass string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("smtp: unexpected server challenge for PLAIN")
	}
	return nil, nil
}

// loginAuth is AUTH LOGIN (Microsoft 365 and older servers): the username
// then the password, each asked for by the server.
type loginAuth struct {
	user, pass string
	step       int
}

func (a *loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	a.step = 0
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.pass), nil
	}
	return nil, errors.New("smtp: unexpected server challenge for LOGIN")
}
