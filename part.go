package mail

import (
	"mime/quotedprintable"
	"strings"
)

// writePart writes one body part's headers and its body in
// quoted-printable, with CRLF line endings.
func writePart(b *strings.Builder, contentType, body string) {
	b.WriteString("Content-Type: " + contentType + "; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(b)
	// Line endings become CRLF; quotedprintable keeps a CRLF as a hard
	// line break.
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	_, _ = w.Write([]byte(body))
	_ = w.Close()
	b.WriteString("\r\n")
}
