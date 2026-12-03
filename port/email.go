package port

import "context"

// Message is one email for a Mailer to deliver. Subject, HTML and Text are
// already rendered by the TemplateProvider; Text may be empty when the
// provider produced no plain-text part, HTML never is.
//
// Data is the value the email was rendered from, such as VerificationData or
// PasswordResetData, so a mailer can read the code or link without parsing
// the text, or send Kind and Data through a provider's hosted template. It
// is nil only for a message outside the template set: the seed-admin
// command's mailer check. Data holds the same secrets as the body (codes and
// links); never log a Message whole.
type Message struct {
	To      string
	Subject string
	HTML    string
	Text    string
	Data    TemplateData
}

// Kind names the email, Data.Template(), or "" when Data is nil.
func (m Message) Kind() EmailTemplateType {
	if m.Data == nil {
		return ""
	}
	return m.Data.Template()
}

// Mailer delivers a Message. Implement this to plug in a transactional
// email provider (Resend, Postmark, SES, ...) via WithMailer; the built-in
// SMTP and dev-only Log mailers both satisfy it. Mailer handles transport,
// never template content. Send should return a non-nil error only on a real
// delivery failure — synchronous operations may surface that as a 500;
// queued public recovery retries it outside the request. Send must honor
// context cancellation and deadlines so Auth.Close can stop an in-flight
// recovery delivery.
type Mailer interface {
	Send(ctx context.Context, msg Message) error
}
