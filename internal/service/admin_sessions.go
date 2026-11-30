package service

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// RevokeUserSessions revokes every session for a user.
func (s *AdminService) RevokeUserSessions(ctx context.Context, input api.AdminRevokeUserSessionsInput) error {
	if s.config.AppPermissions != nil && ctx.Value(appManagementContextKey{}) == nil {
		return runAppMutationVoid(ctx, s.config.AppPermissions, appActor(input.ActorID, input.ActorSessionID), "goauth.app.sessions.revoke", func(txCtx context.Context) error { return s.RevokeUserSessions(txCtx, input) })
	}

	if err := s.requireOperation(ctx, input.ActorID, input.ActorSessionID, "goauth.app.sessions.revoke"); err != nil {
		return err
	}
	_, err := s.targetUser(ctx, input.UserID)
	if err != nil {
		return err
	}

	if err := s.sessionSvc.RevokeAll(ctx, input.UserID); err != nil {
		s.log.Error("failed to revoke sessions", "err", err, "user_id", input.UserID)
		return domain.ErrInternal
	}

	s.log.Info("user sessions revoked by admin", "user_id", input.UserID)
	if s.config.AppPermissions != nil && s.audit != nil {
		e := audit.NewAdminEvent(audit.EventAdminSessionsRevoked, input.ActorID, input.UserID)
		if input.ActorSessionID != "" {
			e.SessionID = &input.ActorSessionID
		}
		return s.audit.Record(ctx, e)
	}
	return nil
}

// ListSessions returns active sessions across every user — the
// incident-response view ("who's logged in right now", "every session from
// this IP"), as opposed to ListUserSessions which is scoped to one user.
func (s *AdminService) ListSessions(ctx context.Context, input api.AdminListSessionsInput) (*api.AdminListSessionsResult, error) {
	if err := s.requireOperation(ctx, input.ActorID, input.ActorSessionID, "goauth.app.sessions.read"); err != nil {
		return nil, err
	}
	limit, err := PageLimit(input.Offset, input.Limit)
	if err != nil {
		return nil, err
	}

	sessions, err := s.sessions.ListAll(ctx, s.sessionFilterFromInput(input, limit))
	if err != nil {
		s.log.Error("failed to list sessions", "err", err)
		return nil, domain.ErrInternal
	}

	return &api.AdminListSessionsResult{Sessions: sessions, Limit: limit, Offset: input.Offset}, nil
}

func (s *AdminService) sessionFilterFromInput(input api.AdminListSessionsInput, limit int) storage.SessionFilter {
	return storage.SessionFilter{
		UserID:           input.UserID,
		IP:               input.IP,
		Search:           input.Search,
		CreatedAfter:     input.CreatedAfter,
		CreatedBefore:    input.CreatedBefore,
		ExpiresAfter:     input.ExpiresAfter,
		ExpiresBefore:    input.ExpiresBefore,
		LastActiveAfter:  input.LastActiveAfter,
		LastActiveBefore: input.LastActiveBefore,
		OrderBy:          input.OrderBy,
		OrderDirection:   input.OrderDirection,
		Offset:           input.Offset,
		Limit:            limit,
	}
}

// CountSessions returns how many sessions match the input's filters
// (pagination ignored).
func (s *AdminService) CountSessions(ctx context.Context, input api.AdminListSessionsInput) (int, error) {
	if err := s.requireOperation(ctx, input.ActorID, input.ActorSessionID, "goauth.app.sessions.read"); err != nil {
		return 0, err
	}
	f := s.sessionFilterFromInput(input, 0)
	f.Offset, f.Limit = 0, 0
	n, err := s.sessions.CountAll(ctx, f)
	if err != nil {
		s.log.Error("failed to count sessions", "err", err)
		return 0, domain.ErrInternal
	}
	return n, nil
}

// ListUserSessions returns a page of sessions for a user.
func (s *AdminService) ListUserSessions(ctx context.Context, input api.AdminListUserSessionsInput) ([]domain.Session, int, error) {
	if err := s.requireOperation(ctx, input.ActorID, input.ActorSessionID, "goauth.app.sessions.read"); err != nil {
		return nil, 0, err
	}
	limit, err := PageLimit(input.Offset, input.Limit)
	if err != nil {
		return nil, 0, err
	}
	if _, err := s.targetUser(ctx, input.UserID); err != nil {
		return nil, 0, err
	}

	sessions, total, err := s.sessions.ListByUserID(ctx, input.UserID, input.Offset, limit)
	if err != nil {
		s.log.Error("failed to list user sessions", "err", err, "user_id", input.UserID)
		return nil, 0, domain.ErrInternal
	}

	return sessions, total, nil
}

// RevokeUserSession revokes one session for a user.
func (s *AdminService) RevokeUserSession(ctx context.Context, input api.AdminRevokeUserSessionInput) error {
	if s.config.AppPermissions != nil && ctx.Value(appManagementContextKey{}) == nil {
		return runAppMutationVoid(ctx, s.config.AppPermissions, appActor(input.ActorID, input.ActorSessionID), "goauth.app.sessions.revoke", func(txCtx context.Context) error { return s.RevokeUserSession(txCtx, input) })
	}

	if err := s.requireOperation(ctx, input.ActorID, input.ActorSessionID, "goauth.app.sessions.revoke"); err != nil {
		return err
	}
	_, err := s.targetUser(ctx, input.UserID)
	if err != nil {
		return err
	}

	revoked, err := s.sessionSvc.RevokeByIDForUser(ctx, api.RevokeSessionForUserInput{
		SessionID: input.SessionID,
		UserID:    input.UserID,
	})
	if err != nil {
		s.log.Error("failed to revoke session", "err", err, "user_id", input.UserID, "session_id", input.SessionID)
		return domain.ErrInternal
	}
	if !revoked {
		return domain.NewError("session_not_found", "Session not found")
	}

	s.log.Info("user session revoked by admin", "user_id", input.UserID, "session_id", input.SessionID)
	if s.config.AppPermissions != nil && s.audit != nil {
		e := audit.NewAdminEvent(audit.EventAdminSessionRevoked, input.ActorID, input.UserID)
		if input.ActorSessionID != "" {
			e.SessionID = &input.ActorSessionID
		}
		e.Metadata = map[string]any{"revokedSessionId": input.SessionID}
		return s.audit.Record(ctx, e)
	}
	return nil
}
