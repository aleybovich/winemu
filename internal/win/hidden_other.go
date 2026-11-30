//go:build !darwin

package win

import "os"

// Hosts without a hidden mark: names that begin with a dot are not hidden
// files on Windows.
func hostHidden(os.FileInfo) bool { return false }

func setHostHidden(string, os.FileInfo, bool) error { return nil }
