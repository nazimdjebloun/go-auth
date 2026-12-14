package httperr

import "net/http"

var byCode = map[string]int{
	"forbidden":         http.StatusForbidden,
	"revision_mismatch": http.StatusPreconditionFailed,
}
