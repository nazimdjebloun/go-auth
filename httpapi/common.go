package httpapi

// MessageResponse is the body of a route whose only result is that it
// succeeded. Message is for people; do not branch on it.
type MessageResponse struct {
	Message string `json:"message"`
}

// CountResponse is the body of every /count route: how many items the
// matching list holds across all its pages.
type CountResponse struct {
	Count int `json:"count"`
}

// Page selects a page of a list. A list without Limit returns its default
// page size; a list rejects a Limit above its maximum.
type Page struct {
	Offset int  `query:"offset" min:"0"`
	Limit  *int `query:"limit" min:"1"`
}
