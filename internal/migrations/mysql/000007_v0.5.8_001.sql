-- goauth:statement
ALTER TABLE `verification_tokens` DROP INDEX `user_id`, ADD INDEX `idx_verification_tokens_expires_at` (`expires_at`, `id`), ADD INDEX `idx_verification_tokens_user_type_created` (`user_id`, `type`, `created_at`);

