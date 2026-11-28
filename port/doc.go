// Package port declares the interfaces you implement to extend go-auth: a
// Mailer, an OAuthProvider (with the OAuthProfile it returns), a
// TemplateProvider with its template data types and URLValidator, and a
// password Hasher (optionally a PasswordInputLimiter). Pass implementations
// with WithMailer, WithProvider, WithTemplates and PasswordHashingConfig.
//
// Storage is not an extension point: go-auth is SQL-only, and the interfaces
// its services use to reach the database are internal.
package port
