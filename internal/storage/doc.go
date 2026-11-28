// Package storage declares the narrow interfaces go-auth's services use to
// reach persistence and its other internal dependencies: the repositories,
// TxManager, the recovery queue, TokenGenerator and SnapshotCache. Each
// service depends only on the slice it uses. internal/sqlstore implements
// them for every supported SQL dialect; they are not an extension point.
package storage
