//go:build js && wasm

package importer

// DiscoverLocalSessions is a no-op under js/wasm where host filesystem
// scanning is unavailable.
func DiscoverLocalSessions() ([]DiscoveredSession, error) {
	return nil, nil
}
