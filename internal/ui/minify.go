package ui

import (
	"bytes"

	tdminify "github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/js"
)

// minifier minifies the bundles and the pages' own stylesheets and
// scripts. The JS minifier shortens only names local to a function or
// block, never top-level declarations, so one file can call another's
// helpers.
var minifier = func() *tdminify.M {
	m := tdminify.New()
	m.Add(cssMediaType, &css.Minifier{})
	m.Add(jsMediaType, &js.Minifier{})
	return m
}()

// minify returns body minified for its media type. A source that doesn't
// parse is an error, so a syntax error stops the server at startup
// instead of breaking the page in the browser.
func minify(mediaType string, body []byte) ([]byte, error) {
	// The parser may write into its input, so it gets a copy.
	return minifier.Bytes(mediaType, bytes.Clone(body))
}
