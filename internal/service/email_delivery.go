package service

import (
	"context"
	"fmt"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/port"
)

// Delivery can fail because the request was canceled. Give cleanup a separate
// bounded context so an undelivered code cannot suppress the next request.
func discardUndeliveredToken(ctx context.Context, tokens storage.TokenRepository, id string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := tokens.DeleteUnusedByID(cleanupCtx, id); err != nil {
		return fmt.Errorf("discard undelivered token: %w", err)
	}
	return nil
}

func sendEmailChangedNotice(ctx context.Context, mailer port.Mailer, templates port.TemplateProvider, appName, email string) error {
	data := port.EmailChangedData{AppName: appName}
	message, err := templates.Render(data)
	if err != nil {
		return err
	}
	return mailer.Send(ctx, newMessage(email, message, data))
}

// newMessage is what a Mailer receives: the rendered email and the data it
// was rendered from, so a mailer can read the code or link without parsing
// the text, or send through a provider's hosted template.
func newMessage(to string, rendered port.TemplateResult, data port.TemplateData) port.Message {
	return port.Message{To: to, Subject: rendered.Subject, HTML: rendered.HTML, Text: rendered.Text, Data: data}
}
