// Package storeseam carries test seams from package store to storetest.
// Go lets only packages under internal/store import it, so no product
// code can reach what it holds.
package storeseam

// WithoutSync returns a store.Option that opens the writer with
// synchronous(OFF) instead of FULL, so commits are never synced to disk.
// Package store sets it when it loads; storetest uses it for its
// temporary databases.
var WithoutSync func() any
