//go:build !unix

package mosh

import "os"

// ownedBySelf can't read a file's owner here, so no folder is trusted.
func ownedBySelf(os.FileInfo) bool { return false }
