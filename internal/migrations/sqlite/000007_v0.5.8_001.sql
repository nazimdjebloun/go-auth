-- goauth:statement
CREATE INDEX `idx_verification_tokens_user_type_created` ON `verification_tokens` (`user_id`, `type`, `created_at`);

-- goauth:statement
CREATE INDEX `idx_verification_tokens_expires_at` ON `verification_tokens` (`expires_at`, `id`);

