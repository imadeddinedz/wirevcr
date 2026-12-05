package ui

import "embed"

// DistFS embeds the standalone zero-dependency local web inspector UI assets.
//
//go:embed dist/*
var DistFS embed.FS
