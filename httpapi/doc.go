// Package httpapi defines the JSON bodies and query parameters of go-auth's
// built-in HTTP routes: a Request type for each JSON body a route accepts, a
// Query type for each route that reads query parameters, and a Response type
// for each body it returns, where the body is not already a type from api or
// domain.
//
// The types are the HTTP contract. go-auth's handlers decode and encode
// exactly these types, and the OpenAPI document describes the routes from
// them, so a Go client can use them to call go-auth over HTTP. They carry
// no behavior: the operations themselves take the transport-neutral inputs
// in package api, which a handler fills from the request and from the
// signed-in caller. A request body never names the caller.
//
// Query types read their parameters through `query` tags. A parameter that
// is missing or empty leaves its field unset; a value of the wrong form is
// rejected with invalid_input.
package httpapi
