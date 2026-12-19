// Package mail builds email messages and defines the one interface every
// sender implements.
//
// A Message is plain data: who it is from, whom it goes to, a subject, a
// text body and an optional HTML body. Bytes turns it into an RFC 5322
// message with MIME parts, ready for any transport. Sender is what an app
// depends on; the smtp package is one implementation, and a test, a queue or
// an HTTP API of a mail provider can be another.
//
// The package uses the standard library only.
package mail

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"time"
)

// Address is one mailbox: an optional display name and an email address.
type Address struct {
	// Name is the display name ("Acme Support"); empty for none.
	Name string
	// Email is the address itself (support@example.com).
	Email string
}

// ParseAddress reads one address as RFC 5322 writes it ("Acme Support
// <support@example.com>" or "support@example.com").
func ParseAddress(s string) (Address, error) {
	a, err := mail.ParseAddress(s)
	if err != nil {
		return Address{}, fmt.Errorf("%w: %q: %v", ErrBadAddress, s, err)
	}
	return Address{Name: a.Name, Email: a.Address}, nil
}

// String writes the address for a header: the name encoded when it is not
// plain ASCII, and quoted when it needs to be.
func (a Address) String() string {
	return (&mail.Address{Name: a.Name, Address: a.Email}).String()
}

// check refuses an address that is not exactly one mailbox, or that holds a
// line break (which would let a value add headers).
func (a Address) check() error {
	if hasBreak(a.Name) || hasBreak(a.Email) {
		return fmt.Errorf("%w: a line break in an address", ErrHeaderInjection)
	}
	p, err := mail.ParseAddress(a.Email)
	if err != nil || p.Address != a.Email || p.Name != "" {
		return fmt.Errorf("%w: %q", ErrBadAddress, a.Email)
	}
	return nil
}

// Header is one extra header of a message, in the order given.
type Header struct {
	Name  string
	Value string
}

// Message is one email.
type Message struct {
	From Address
	// To, Cc and Bcc are the recipients; Bcc is sent to but never written
	// into the message. At least one recipient is needed.
	To, Cc, Bcc []Address
	// ReplyTo is where replies go when it is not From.
	ReplyTo []Address
	Subject string
	// Text is the plain text body. HTML, when set, is sent beside it as
	// the alternative a mail program shows when it can; Text should still
	// say the same for the others.
	Text string
	HTML string
	// Headers are extra headers (List-Unsubscribe, X-Entity-Ref-ID). The
	// ones Bytes writes itself (From, To, Cc, Bcc, Reply-To, Subject, Date,
	// Message-ID, MIME-Version, Content-*) are refused here.
	Headers []Header
	// Date is the message's date; zero is the time Bytes runs.
	Date time.Time
	// MessageID is the Message-ID without angle brackets; empty makes one
	// at random under the sender's domain.
	MessageID string
}

// The refusals of a message, each wrapped with what was wrong.
var (
	// ErrNoSender: From has no address.
	ErrNoSender = errors.New("mail: the message has no sender")
	// ErrNoRecipient: To, Cc and Bcc are all empty.
	ErrNoRecipient = errors.New("mail: the message has no recipient")
	// ErrBadAddress: an address that is not exactly one mailbox.
	ErrBadAddress = errors.New("mail: not an email address")
	// ErrHeaderInjection: a line break in a header's name or value, or a
	// header Bytes writes itself given in Headers.
	ErrHeaderInjection = errors.New("mail: a header that would change the message's headers")
)

// Recipients are every address the message is sent to (To, Cc and Bcc),
// in that order, each once.
func (m Message) Recipients() []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range [][]Address{m.To, m.Cc, m.Bcc} {
		for _, a := range list {
			k := strings.ToLower(a.Email)
			if !seen[k] {
				seen[k] = true
				out = append(out, a.Email)
			}
		}
	}
	return out
}

// Check refuses a message no sender may send: no sender, no recipient, an
// address that is not one mailbox, or a header that could add others.
func (m Message) Check() error {
	if m.From.Email == "" {
		return ErrNoSender
	}
	if len(m.To)+len(m.Cc)+len(m.Bcc) == 0 {
		return ErrNoRecipient
	}
	for _, list := range [][]Address{{m.From}, m.To, m.Cc, m.Bcc, m.ReplyTo} {
		for _, a := range list {
			if err := a.check(); err != nil {
				return err
			}
		}
	}
	if hasBreak(m.Subject) || hasBreak(m.MessageID) {
		return fmt.Errorf("%w: a line break in the subject or message id", ErrHeaderInjection)
	}
	for _, h := range m.Headers {
		if h.Name == "" || hasBreak(h.Name) || hasBreak(h.Value) || strings.ContainsAny(h.Name, ": ") {
			return fmt.Errorf("%w: header %q", ErrHeaderInjection, h.Name)
		}
		if reserved[strings.ToLower(h.Name)] {
			return fmt.Errorf("%w: %s is written by the message itself", ErrHeaderInjection, h.Name)
		}
	}
	return nil
}

// reserved are the headers Bytes writes itself.
var reserved = map[string]bool{
	"from": true, "to": true, "cc": true, "bcc": true, "reply-to": true, "subject": true, "date": true,
	"message-id": true, "mime-version": true, "content-type": true, "content-transfer-encoding": true,
}

// hasBreak reports a carriage return, line feed or NUL.
func hasBreak(s string) bool { return strings.ContainsAny(s, "\r\n\x00") }

// Bytes writes the message as RFC 5322 text with CRLF line endings: its
// headers, then the text body, or a multipart/alternative of the text and
// HTML bodies, each UTF-8 in quoted-printable. A non-ASCII subject or name
// is encoded as RFC 2047 says. It refuses what Check refuses.
func (m Message) Bytes() ([]byte, error) {
	if err := m.Check(); err != nil {
		return nil, err
	}
	var b strings.Builder
	head := func(name, value string) { b.WriteString(name + ": " + value + "\r\n") }
	date := m.Date
	if date.IsZero() {
		date = time.Now()
	}
	id := m.MessageID
	if id == "" {
		var err error
		if id, err = newMessageID(m.From.Email); err != nil {
			return nil, err
		}
	}
	head("From", m.From.String())
	if len(m.To) > 0 {
		head("To", join(m.To))
	}
	if len(m.Cc) > 0 {
		head("Cc", join(m.Cc))
	}
	if len(m.ReplyTo) > 0 {
		head("Reply-To", join(m.ReplyTo))
	}
	head("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	head("Date", date.Format(time.RFC1123Z))
	head("Message-ID", "<"+id+">")
	head("MIME-Version", "1.0")
	for _, h := range m.Headers {
		head(h.Name, mime.QEncoding.Encode("utf-8", h.Value))
	}
	if m.HTML == "" {
		writePart(&b, "text/plain", m.Text)
		return []byte(b.String()), nil
	}
	boundary, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	head("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	b.WriteString("\r\n")
	b.WriteString("--" + boundary + "\r\n")
	writePart(&b, "text/plain", m.Text)
	b.WriteString("\r\n--" + boundary + "\r\n")
	writePart(&b, "text/html", m.HTML)
	b.WriteString("\r\n--" + boundary + "--\r\n")
	return []byte(b.String()), nil
}

// join writes a list of addresses for one header.
func join(as []Address) string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return strings.Join(out, ", ")
}

// newMessageID is a random id under the sender's domain.
func newMessageID(from string) (string, error) {
	r, err := randomHex(16)
	if err != nil {
		return "", err
	}
	domain := "localhost"
	if at := strings.LastIndexByte(from, '@'); at >= 0 && at < len(from)-1 {
		domain = from[at+1:]
	}
	return r + "@" + domain, nil
}

// randomHex is n random bytes in hex.
func randomHex(n int) (string, error) {
	p := make([]byte, n)
	if _, err := rand.Read(p); err != nil {
		return "", fmt.Errorf("mail: random: %w", err)
	}
	return hex.EncodeToString(p), nil
}

// Sender sends messages. The smtp package's Sender is one; a test fake,
// a queue or a provider's HTTP API can be another.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// SenderFunc adapts a function to Sender.
type SenderFunc func(ctx context.Context, m Message) error

// Send calls f.
func (f SenderFunc) Send(ctx context.Context, m Message) error { return f(ctx, m) }
