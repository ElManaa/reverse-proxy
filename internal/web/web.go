// Package web embeds the dashboard's static files into the binary.
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var files embed.FS

func Files() fs.FS {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err) // the directory is part of the binary
	}
	return sub
}
