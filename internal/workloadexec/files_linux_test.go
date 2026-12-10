// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenExecutableSizeProfile(t *testing.T) {
	const (
		executablePath = "/executable"
		// The executable has the same byte size as the Railpack Node.js 24.24.0 binary.
		railpackNodeSize = 126_954_960
		// SHA-256 of the ELF magic followed by zero bytes up to railpackNodeSize.
		railpackSizeSHA256 = "aa0a17e65e702255fdb269d704b433f8949da46d905c8ac4520d68dbb7d965ab"
		profileError       = "file is outside the pinned executable profile"
	)
	for _, tt := range []struct {
		name    string
		magic   string
		size    int64
		image   bool
		sha256  string
		wantErr string
	}{
		{"Railpack-sized application", "\x7fELF", railpackNodeSize, true, railpackSizeSHA256, ""},
		{"same size exceeds launcher limit", "\x7fELF", railpackNodeSize, false, railpackSizeSHA256, profileError},
		{"over application limit", "\x7fELF", (128 << 20) + 1, true, railpackSizeSHA256, profileError},
		{"large application with wrong digest", "\x7fELF", railpackNodeSize, true, strings.Repeat("0", 64), "pinned executable SHA-256 does not match"},
		{"large application without ELF magic", "text", railpackNodeSize, true, railpackSizeSHA256, "pinned executable is not ELF"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, executablePath)
			if err := os.WriteFile(path, []byte(tt.magic), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path, tt.size); err != nil {
				t.Fatal(err)
			}
			root, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(root)
			file, err := openExecutable(root, executablePath, tt.sha256, tt.image)
			if file != nil {
				defer file.Close()
			}
			if tt.wantErr == "" {
				if err != nil || file == nil {
					t.Fatalf("openExecutable returned file %v, error %v", file, err)
				}
			} else if file != nil || err == nil || err.Error() != tt.wantErr {
				t.Fatalf("openExecutable returned file %v, error %v, want error %q", file, err, tt.wantErr)
			}
		})
	}
}
