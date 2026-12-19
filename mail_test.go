package mail_test

import (
	"errors"
	"io"
	"mime"
	"net/mail"
	"strings"
	"testing"
	"time"

	ubmail "github.com/ubgo/mail"
)

func msg() ubmail.Message {
	return ubmail.Message{
		From:    ubmail.Address{Name: "Acme Support", Email: "support@example.com"},
		To:      []ubmail.Address{{Email: "alice@example.com"}},
		Subject: "Hello",
		Text:    "Hi Alice.\n.\nBye.",
		Date:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

// TestBytes_TextOnly: a text message parses back with the standard
// library: its headers, a Message-ID under the sender's domain, and the
// body with CRLF line endings.
func TestBytes_TextOnly(t *testing.T) {
	b, err := msg().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ReplaceAll(string(b), "\r\n", ""), "\n") {
		t.Fatal("a bare LF in the message")
	}
	m, err := mail.ReadMessage(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"From":         `"Acme Support" <support@example.com>`,
		"To":           "<alice@example.com>",
		"Subject":      "Hello",
		"Mime-Version": "1.0",
		"Content-Type": "text/plain; charset=UTF-8",
		"Date":         "Fri, 02 Jan 2026 03:04:05 +0000",
	} {
		if got := m.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if id := m.Header.Get("Message-Id"); !strings.HasSuffix(id, "@example.com>") {
		t.Errorf("Message-ID %q", id)
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "Hi Alice.\r\n.\r\nBye.") {
		t.Errorf("body %q", body)
	}
}

// TestBytes_HTMLAlternative: with HTML the body is multipart/alternative,
// text first; Bcc is never written; a non-ASCII subject is encoded.
func TestBytes_HTMLAlternative(t *testing.T) {
	m := msg()
	m.HTML = "<p>Hi Alice.</p>"
	m.Bcc = []ubmail.Address{{Email: "audit@example.com"}}
	m.Subject = "Grüße"
	b, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "audit@example.com") {
		t.Fatal("the Bcc address is in the message")
	}
	p, err := mail.ReadMessage(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	ct, params, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
	if ct != "multipart/alternative" || params["boundary"] == "" {
		t.Fatalf("content type %q", p.Header.Get("Content-Type"))
	}
	if strings.Index(s, "text/plain") > strings.Index(s, "text/html") {
		t.Fatal("HTML before text")
	}
	dec, err := new(mime.WordDecoder).DecodeHeader(p.Header.Get("Subject"))
	if err != nil || dec != "Grüße" {
		t.Fatalf("subject %q %v", dec, err)
	}
	if got := m.Recipients(); len(got) != 2 || got[1] != "audit@example.com" {
		t.Fatalf("recipients %v", got)
	}
}

// TestCheck_Refusals: no sender, no recipient, an address that is not one
// mailbox, and every way a value could add a header are refused before
// anything is written.
func TestCheck_Refusals(t *testing.T) {
	cases := map[string]struct {
		edit func(*ubmail.Message)
		want error
	}{
		"no sender":            {func(m *ubmail.Message) { m.From = ubmail.Address{} }, ubmail.ErrNoSender},
		"no recipient":         {func(m *ubmail.Message) { m.To = nil }, ubmail.ErrNoRecipient},
		"two addresses":        {func(m *ubmail.Message) { m.To[0].Email = "a@example.com, b@example.com" }, ubmail.ErrBadAddress},
		"not an address":       {func(m *ubmail.Message) { m.To[0].Email = "alice" }, ubmail.ErrBadAddress},
		"break in subject":     {func(m *ubmail.Message) { m.Subject = "Hi\r\nBcc: evil@example.com" }, ubmail.ErrHeaderInjection},
		"break in name":        {func(m *ubmail.Message) { m.From.Name = "A\nBcc: x@example.com" }, ubmail.ErrHeaderInjection},
		"break in header":      {func(m *ubmail.Message) { m.Headers = []ubmail.Header{{"X-A", "1\r\nBcc: x@example.com"}} }, ubmail.ErrHeaderInjection},
		"colon in header name": {func(m *ubmail.Message) { m.Headers = []ubmail.Header{{"X-A: b", "1"}} }, ubmail.ErrHeaderInjection},
		"reserved header":      {func(m *ubmail.Message) { m.Headers = []ubmail.Header{{"bcc", "x@example.com"}} }, ubmail.ErrHeaderInjection},
	}
	for name, c := range cases {
		m := msg()
		m.To = append([]ubmail.Address(nil), m.To...)
		c.edit(&m)
		if _, err := m.Bytes(); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// TestParseAddress reads a name and an address, and refuses junk.
func TestParseAddress(t *testing.T) {
	a, err := ubmail.ParseAddress("Acme <support@example.com>")
	if err != nil || a.Name != "Acme" || a.Email != "support@example.com" {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := ubmail.ParseAddress("not an address"); !errors.Is(err, ubmail.ErrBadAddress) {
		t.Fatal(err)
	}
}
