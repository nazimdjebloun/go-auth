package service

import "github.com/nazimdjebloun/go-auth/domain"

// ValidateSessionRevocation checks the batch input before any database mutation.
// Transports can use the same check to map client errors before delegation.
func ValidateSessionRevocation(sessionIDs []string) error {
	if len(sessionIDs) == 0 {
		return domain.ErrInvalidInput.WithMessage("sessionIds must not be empty")
	}
	if len(sessionIDs) > 100 {
		return domain.ErrInvalidInput.WithMessage("cannot revoke more than 100 sessions at once")
	}
	return nil
}
