package main

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const githubMaxArchiveBytes int64 = 128 << 20
const githubMaxExtractedBytes int64 = 512 << 20
const githubMaxArchiveFiles = 20000

// GitHub wraps every tarball in a single generated repository directory.
// Symlinks (including otherwise safe ones) are deliberately unsupported so that
// no subsequent extraction or Compose input can traverse an archive-created link.
func extractGitHubArchive(source io.Reader, destination string) error {
	compressed := &io.LimitedReader{R: source, N: githubMaxArchiveBytes + 1}
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return fmt.Errorf("invalid GitHub gzip archive")
	}
	defer gz.Close()
	// Bound decompressed metadata too, not just file payloads.
	uncompressed := &io.LimitedReader{R: gz, N: githubMaxExtractedBytes + 1}
	archive := tar.NewReader(uncompressed)
	var root string
	seen := make(map[string]bool)
	var total int64
	for count := 0; ; count++ {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil || count >= githubMaxArchiveFiles {
			return fmt.Errorf("invalid or oversized GitHub tar archive")
		}
		// git-generated archives may carry a global PAX comment with the
		// commit ID. It creates no filesystem entry; reject other metadata.
		if header.Typeflag == tar.TypeXGlobalHeader {
			for key := range header.PAXRecords {
				if key != "comment" {
					return fmt.Errorf("unsupported GitHub archive global metadata")
				}
			}
			continue
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return fmt.Errorf("GitHub archive links and special entries are unsupported")
		}
		name := strings.TrimSuffix(header.Name, "/")
		if !githubRelativePath(name) || header.Size < 0 {
			return fmt.Errorf("unsafe GitHub archive path")
		}
		parts := strings.SplitN(name, "/", 2)
		if root == "" {
			root = parts[0]
		}
		if parts[0] != root || (len(parts) == 1 && header.Typeflag != tar.TypeDir) {
			return fmt.Errorf("GitHub archive must have one repository root")
		}
		if seen[name] {
			return fmt.Errorf("duplicate GitHub archive entry")
		}
		seen[name] = true
		if len(parts) == 1 {
			continue
		}
		target := filepath.Join(destination, filepath.FromSlash(parts[1]))
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0755); err != nil {
				return fmt.Errorf("create GitHub snapshot directory failed")
			}
			continue
		}
		if header.Size > githubMaxExtractedBytes-total {
			return fmt.Errorf("GitHub archive exceeds extracted size limit")
		}
		total += header.Size
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return fmt.Errorf("create GitHub snapshot directory failed")
		}
		mode := os.FileMode(0644)
		if header.Mode&0111 != 0 {
			mode = 0755
		}
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return fmt.Errorf("create GitHub snapshot file failed")
		}
		_, copyErr := io.CopyN(file, archive, header.Size)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil {
			return fmt.Errorf("write GitHub snapshot file failed")
		}
	}
	// Consume the gzip footer and any trailing data so truncation, checksum
	// failures, and oversized streams cannot hide behind tar's end marker.
	_, err = io.Copy(io.Discard, uncompressed)
	if err != nil || compressed.N <= 0 || uncompressed.N <= 0 || root == "" {
		return fmt.Errorf("invalid or oversized GitHub archive stream")
	}
	return nil
}
