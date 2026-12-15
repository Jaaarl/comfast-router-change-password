// Package web embeds the static frontend into the executable.
package web

import "embed"

// Files contains the frontend assets.
//
//go:embed index.html app.js style.css
var Files embed.FS
