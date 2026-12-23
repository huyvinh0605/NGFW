//go:build !linux

package runtime

// Portable hashing tests do not stand in for a Linux ownership proof.
func trustedPath(string) error { return ErrArtifact }
