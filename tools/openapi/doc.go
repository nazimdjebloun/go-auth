// Package openapi holds go-auth's HTTP contract tests. It is its own module
// so the tools it needs never become dependencies of go-auth itself.
//
// The tests drive every built-in route on an in-process instance with every
// feature on, and record the JSON shape of each response in
// testdata/shapes.json. A change to what a route returns fails the test until
// the golden is regenerated on purpose:
//
//	go test ./... -update
package openapi
