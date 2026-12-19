// Package smtptest is a small SMTP server for tests: it listens on a free
// port of 127.0.0.1, speaks the parts of SMTP a sender uses (EHLO, STARTTLS,
// AUTH PLAIN and LOGIN, MAIL, RCPT, DATA, RSET, NOOP, QUIT), keeps every
// message it accepts, and can refuse a sign-in, a sender or a recipient the
// way a real provider does, so the tests of a sender, and of an app that
// sends mail, run with no network and no mail account.
//
// It is not a mail server: it delivers nothing and checks nothing but what
// its Options say. Use it only in tests.
package smtptest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Security is how the server protects the connection.
type Security string

// The ways the server can protect the connection.
const (
	// None: plain text, no STARTTLS offered.
	None Security = "none"
	// StartTLS: plain text first, STARTTLS offered and required before
	// AUTH (the usual port 587).
	StartTLS Security = "starttls"
	// ImplicitTLS: TLS from the first byte (the usual port 465).
	ImplicitTLS Security = "tls"
)

// Options say how the server behaves. The zero value is a plain-text server
// that needs no sign-in and accepts everything.
type Options struct {
	Security Security
	// Username and Password, when Username is set, are the only sign-in
	// accepted; MAIL before a sign-in is refused (530).
	Username, Password string
	// RefuseSender, when set, refuses MAIL FROM with this code and text
	// ("550 5.7.1 Sender address rejected: not owned by user").
	RefuseSender string
	// RefuseRecipients maps an address to the reply that refuses it at
	// RCPT TO ("550 5.1.1 User unknown").
	RefuseRecipients map[string]string
	// Mechanisms are the sign-in mechanisms offered; empty offers PLAIN
	// and LOGIN.
	Mechanisms []string
	// Hang makes the server accept connections and never answer: a host
	// that does not reply, for a sender's timeout.
	Hang bool
}

// Message is one message the server accepted.
type Message struct {
	From string
	To   []string
	// Data is what came after DATA, with CRLF line endings, the final dot
	// line removed and dot-stuffing undone.
	Data string
	// TLS and Authenticated say how the session that sent it was protected
	// and signed in.
	TLS           bool
	Authenticated bool
}

// Server is a running test server. Close it when done (New closes it at
// the end of the test).
type Server struct {
	opts     Options
	ln       net.Listener
	tlsConf  *tls.Config
	pool     *x509.CertPool
	mu       sync.Mutex
	messages []Message
	conns    sync.WaitGroup
	closed   chan struct{}
}

// New starts a server for the test and closes it when the test ends.
func New(t testing.TB, o Options) *Server {
	t.Helper()
	s, err := Start(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// Start starts a server outside a test; Close stops it.
func Start(o Options) (*Server, error) {
	if o.Security == "" {
		o.Security = None
	}
	s := &Server{opts: o, closed: make(chan struct{})}
	if o.Security != None {
		if err := s.makeCert(); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("smtptest: listen: %w", err)
	}
	if o.Security == ImplicitTLS {
		ln = tls.NewListener(ln, s.tlsConf)
	}
	s.ln = ln
	go s.serve()
	return s, nil
}

// Host is the server's host (127.0.0.1).
func (s *Server) Host() string { return "127.0.0.1" }

// Port is the server's port.
func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// Addr is host:port.
func (s *Server) Addr() string { return net.JoinHostPort(s.Host(), strconv.Itoa(s.Port())) }

// ClientTLS is a TLS configuration that trusts this server's certificate,
// for the sender under test; nil for a server with no TLS.
func (s *Server) ClientTLS() *tls.Config {
	if s.pool == nil {
		return nil
	}
	return &tls.Config{RootCAs: s.pool, ServerName: s.Host(), MinVersion: tls.VersionTLS12}
}

// Messages are the messages accepted so far, oldest first.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.messages...)
}

// Close stops the server and waits for its sessions to end.
func (s *Server) Close() {
	select {
	case <-s.closed:
		return
	default:
	}
	close(s.closed)
	_ = s.ln.Close()
	s.conns.Wait()
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.conns.Add(1)
		go func() {
			defer s.conns.Done()
			s.session(c)
		}()
	}
}

// makeCert makes a self-signed certificate for 127.0.0.1 and localhost.
func (s *Server) makeCert() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("smtptest: key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "smtptest"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("smtptest: certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("smtptest: certificate: %w", err)
	}
	s.pool = x509.NewCertPool()
	s.pool.AddCert(cert)
	s.tlsConf = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	return nil
}

// session is one client's conversation.
type session struct {
	s      *Server
	c      net.Conn
	r      *bufio.Reader
	w      *bufio.Writer
	tls    bool
	authed bool
	from   string
	to     []string
}

func (s *Server) session(c net.Conn) {
	defer func() { _ = c.Close() }()
	if s.opts.Hang {
		<-s.closed
		return
	}
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	ss := &session{s: s, c: c, r: bufio.NewReader(c), w: bufio.NewWriter(c), tls: s.opts.Security == ImplicitTLS}
	ss.reply("220 smtptest ready")
	for {
		line, err := ss.r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		if !ss.handle(strings.ToUpper(verb), arg) {
			return
		}
	}
}

func (ss *session) reply(lines ...string) {
	for _, l := range lines {
		_, _ = ss.w.WriteString(l + "\r\n")
	}
	_ = ss.w.Flush()
}

// handle answers one command; false ends the session.
func (ss *session) handle(verb, arg string) bool {
	o := ss.s.opts
	switch verb {
	case "EHLO", "HELO":
		ext := []string{"250-smtptest", "250-8BITMIME"}
		if o.Security == StartTLS && !ss.tls {
			ext = append(ext, "250-STARTTLS")
		}
		if o.Username != "" && (ss.tls || o.Security == None) {
			mechs := o.Mechanisms
			if len(mechs) == 0 {
				mechs = []string{"PLAIN", "LOGIN"}
			}
			ext = append(ext, "250-AUTH "+strings.Join(mechs, " "))
		}
		ext = append(ext, "250 SIZE 10485760")
		ss.reply(ext...)
	case "STARTTLS":
		if o.Security != StartTLS || ss.tls {
			ss.reply("502 5.5.1 STARTTLS not offered")
			return true
		}
		ss.reply("220 2.0.0 go ahead")
		tc := tls.Server(ss.c, ss.s.tlsConf)
		if err := tc.Handshake(); err != nil {
			return false
		}
		ss.c, ss.tls = tc, true
		ss.r, ss.w = bufio.NewReader(tc), bufio.NewWriter(tc)
		ss.authed, ss.from, ss.to = false, "", nil
	case "AUTH":
		ss.auth(arg)
	case "MAIL":
		if o.Username != "" && !ss.authed {
			ss.reply("530 5.7.0 Authentication required")
			return true
		}
		if o.RefuseSender != "" {
			ss.reply(o.RefuseSender)
			return true
		}
		ss.from, ss.to = pathOf(arg), nil
		ss.reply("250 2.1.0 OK")
	case "RCPT":
		if ss.from == "" {
			ss.reply("503 5.5.1 MAIL first")
			return true
		}
		to := pathOf(arg)
		if r, ok := o.RefuseRecipients[to]; ok {
			ss.reply(r)
			return true
		}
		ss.to = append(ss.to, to)
		ss.reply("250 2.1.5 OK")
	case "DATA":
		if len(ss.to) == 0 {
			ss.reply("503 5.5.1 RCPT first")
			return true
		}
		ss.reply("354 end with <CRLF>.<CRLF>")
		data, err := ss.readData()
		if err != nil {
			return false
		}
		ss.s.mu.Lock()
		ss.s.messages = append(ss.s.messages, Message{From: ss.from, To: ss.to, Data: data, TLS: ss.tls, Authenticated: ss.authed})
		ss.s.mu.Unlock()
		ss.from, ss.to = "", nil
		ss.reply("250 2.0.0 queued")
	case "RSET":
		ss.from, ss.to = "", nil
		ss.reply("250 2.0.0 OK")
	case "NOOP":
		ss.reply("250 2.0.0 OK")
	case "QUIT":
		ss.reply("221 2.0.0 bye")
		return false
	default:
		ss.reply("502 5.5.2 command not recognized")
	}
	return true
}

// auth checks AUTH PLAIN or LOGIN against the options.
func (ss *session) auth(arg string) {
	o := ss.s.opts
	if o.Username == "" || (!ss.tls && o.Security != None) {
		ss.reply("503 5.5.1 AUTH not offered")
		return
	}
	mech, initial, _ := strings.Cut(arg, " ")
	var user, pass string
	switch strings.ToUpper(mech) {
	case "PLAIN":
		if initial == "" {
			ss.reply("334 ")
			initial = ss.readLine()
		}
		b, _ := base64.StdEncoding.DecodeString(initial)
		parts := strings.Split(string(b), "\x00")
		if len(parts) == 3 {
			user, pass = parts[1], parts[2]
		}
	case "LOGIN":
		ss.reply("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
		u, _ := base64.StdEncoding.DecodeString(ss.readLine())
		ss.reply("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
		p, _ := base64.StdEncoding.DecodeString(ss.readLine())
		user, pass = string(u), string(p)
	default:
		ss.reply("504 5.5.4 mechanism not supported")
		return
	}
	if user != o.Username || pass != o.Password {
		ss.reply("535 5.7.8 Username and Password not accepted")
		return
	}
	ss.authed = true
	ss.reply("235 2.7.0 Authentication successful")
}

func (ss *session) readLine() string {
	l, _ := ss.r.ReadString('\n')
	return strings.TrimRight(l, "\r\n")
}

// readData reads the message up to the dot line, undoing dot-stuffing.
func (ss *session) readData() (string, error) {
	var b strings.Builder
	for {
		l, err := ss.r.ReadString('\n')
		if err != nil {
			return "", err
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "." {
			return b.String(), nil
		}
		b.WriteString(strings.TrimPrefix(l, ".") + "\r\n")
	}
}

// pathOf is the address of "FROM:<a@b> SIZE=1" or "TO:<a@b>".
func pathOf(arg string) string {
	_, p, _ := strings.Cut(arg, ":")
	p = strings.TrimSpace(p)
	if i := strings.IndexByte(p, ' '); i >= 0 {
		p = p[:i]
	}
	return strings.Trim(p, "<>")
}
