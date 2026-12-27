// Package fixtures exposes canonical protocol JSON documents for contract tests.
package fixtures

import "embed"

// FS contains testdata/frames (valid frame examples) and testdata/edge
// (unknown fields, unknown frames, and version mismatch).
//
//go:embed testdata
var FS embed.FS
