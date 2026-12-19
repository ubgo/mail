package mail_test

import (
	"context"
	"fmt"

	"github.com/ubgo/mail"
	"github.com/ubgo/mail/smtp"
	"github.com/ubgo/mail/smtptest"
)

// Example sends one message through a provider over STARTTLS and shows
// what a person reads when the provider refuses it.
func Example() {
	srv, err := smtptest.Start(smtptest.Options{Security: smtptest.StartTLS, Username: "app@example.com", Password: "s3cret"})
	if err != nil {
		panic(err)
	}
	defer srv.Close()

	s, err := smtp.New(smtp.Config{
		Host: srv.Host(), Port: srv.Port(), // smtp.example.com, 587
		Username: "app@example.com", Password: "s3cret",
		Security:  smtp.StartTLS,
		TLSConfig: srv.ClientTLS(), // nil in production: the system's roots
	})
	if err != nil {
		panic(err)
	}
	err = s.Send(context.Background(), mail.Message{
		From:    mail.Address{Name: "Acme", Email: "no-reply@example.com"},
		To:      []mail.Address{{Email: "alice@example.com"}},
		Subject: "Welcome",
		Text:    "Hello Alice.",
	})
	fmt.Println(err, len(srv.Messages()))
	// Output: <nil> 1
}
