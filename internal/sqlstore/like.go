package sqlstore

import "strings"

// likeEscape follows every LIKE and ILIKE comparison built from a search
// term. '!' rather than the more usual backslash: in a MySQL string literal a
// backslash is itself an escape, so '\' would need writing differently per
// dialect, while '!' means the same in all three.
const likeEscape = ` ESCAPE '!'`

var likeEscaper = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

// likeContains returns a pattern matching values that contain term
// literally. Without escaping, a search for "a_b" also matched "axb", and a
// search for "%" matched every row.
func likeContains(term string) string {
	return "%" + likeEscaper.Replace(term) + "%"
}

// likePrefix returns a pattern matching values that start with term
// literally.
func likePrefix(term string) string {
	return likeEscaper.Replace(term) + "%"
}
