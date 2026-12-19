//go:build !unix

package collector

import "os"

func inode(fi os.FileInfo) uint64 { return uint64(fi.ModTime().UnixNano()) }
