package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

type githubTestEntry struct {
	name string
	body string
	kind byte
	link string
}

func githubTestArchive(t *testing.T, entries ...githubTestEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	for _, entry := range entries {
		kind := entry.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		header := &tar.Header{Name: entry.name, Typeflag: kind, Mode: 06777, Linkname: entry.link}
		if kind == tar.TypeReg {
			header.Size = int64(len(entry.body))
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			if _, err := archive.Write([]byte(entry.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestGitHubArchiveContainsFullSnapshot(t *testing.T) {
	archive := githubTestArchive(t,
		githubTestEntry{name: "owner-app-sha/", kind: tar.TypeDir},
		githubTestEntry{name: "owner-app-sha/deploy/compose.yaml", body: "services: {}\n"},
		githubTestEntry{name: "owner-app-sha/deploy/app.env", body: "VALUE=example\n"},
		githubTestEntry{name: "owner-app-sha/Dockerfile", body: "FROM scratch\n"},
	)
	dir := t.TempDir()
	if err := extractGitHubArchive(bytes.NewReader(archive), dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"deploy/compose.yaml", "deploy/app.env", "Dockerfile"} {
		info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSetuid != 0 {
			t.Fatalf("missing or unsafe snapshot file %s: %v", name, err)
		}
	}
}

func TestGitHubArchiveRejectsUnsafeEntries(t *testing.T) {
	cases := map[string][]githubTestEntry{
		"traversal":  {{name: "root/../../escape", body: "bad"}},
		"absolute":   {{name: "/root/file", body: "bad"}},
		"windows":    {{name: `root\..\escape`, body: "bad"}},
		"drive":      {{name: "root/C:/escape", body: "bad"}},
		"symlink":    {{name: "root/link", kind: tar.TypeSymlink, link: "safe"}},
		"hardlink":   {{name: "root/link", kind: tar.TypeLink, link: "root/file"}},
		"fifo":       {{name: "root/pipe", kind: tar.TypeFifo}},
		"device":     {{name: "root/dev", kind: tar.TypeChar}},
		"many roots": {{name: "root/file"}, {name: "other/file"}},
		"duplicate":  {{name: "root/file"}, {name: "root/file"}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if err := extractGitHubArchive(bytes.NewReader(githubTestArchive(t, entries...)), t.TempDir()); err == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
}

func TestGitHubArchiveRejectsOversizeAndTruncation(t *testing.T) {
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{Name: "root/huge", Mode: 0644, Size: githubMaxExtractedBytes + 1}); err != nil {
		t.Fatal(err)
	}
	// Deliberately incomplete payload: its declared size must be rejected before
	// any allocation or attempt to read that payload.
	_ = compressed.Close()
	if err := extractGitHubArchive(bytes.NewReader(buffer.Bytes()), t.TempDir()); err == nil {
		t.Fatal("oversized entry accepted")
	}
	good := githubTestArchive(t, githubTestEntry{name: "root/compose.yaml", body: "services: {}\n"})
	if err := extractGitHubArchive(bytes.NewReader(good[:len(good)-5]), t.TempDir()); err == nil {
		t.Fatal("truncated gzip footer accepted")
	}
}
