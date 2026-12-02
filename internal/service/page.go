package service

import (
	"fmt"

	"github.com/nazimdjebloun/go-auth/domain"
)

// Every list takes one paging rule, whether it is called over HTTP or from
// Go: Offset is zero or more, and Limit is 1 to the list's maximum, with 0
// meaning the list's default. Anything else is invalid_input rather than
// being clamped or ignored, so a caller never gets a different page than it
// asked for without being told, and a negative offset never reaches SQL,
// where PostgreSQL and MySQL reject it.
const (
	defaultPageLimit = 20
	maxPageLimit     = 100

	defaultAuditPageLimit = 50
	maxAuditPageLimit     = 200
)

// PageLimit validates offset and limit for a list with the default bounds
// and returns the limit to use.
func PageLimit(offset, limit int) (int, error) {
	return pageLimit(offset, limit, defaultPageLimit, maxPageLimit)
}

// AuditPageLimit is PageLimit for audit-log lists, which page in larger steps.
func AuditPageLimit(offset, limit int) (int, error) {
	return pageLimit(offset, limit, defaultAuditPageLimit, maxAuditPageLimit)
}

func pageLimit(offset, limit, defaultLimit, maxLimit int) (int, error) {
	if offset < 0 {
		return 0, domain.ErrInvalidInput.WithMessage("offset must be zero or more")
	}
	if limit < 0 || limit > maxLimit {
		return 0, domain.ErrInvalidInput.WithMessage(fmt.Sprintf("limit must be between 1 and %d", maxLimit))
	}
	if limit == 0 {
		return defaultLimit, nil
	}
	return limit, nil
}
