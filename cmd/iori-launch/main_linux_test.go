// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type applicationReport struct {
	PID  int
	Cwd  string
	Argv []string
	Env  map[string]string
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--fixture-launch":
			root := os.Args[2]
			err := launch(os.Args[3:], os.Environ(), func() (*os.File, error) { return os.Open(root) })
			fmt.Fprintln(os.Stderr, "iori-launch:", err)
			os.Exit(1)
		case "--fixture-cli":
			os.Args = os.Args[1:]
			main()
		case "--fixture-application":
			cwd, err := os.Getwd()
			if err != nil {
				os.Exit(3)
			}
			report := applicationReport{PID: os.Getpid(), Cwd: cwd, Argv: os.Args, Env: make(map[string]string)}
			for _, name := range []string{"PATH", "PRESERVED", "BOUND", "EMPTY"} {
				if value, exists := os.LookupEnv(name); exists {
					report.Env[name] = value
				}
			}
			if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
				os.Exit(3)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func TestLaunchExecutesWithLiteralArgumentsAndEnvironment(t *testing.T) {
	root := t.TempDir()
	directory := t.TempDir()
	linkApplication(t, directory, "run-app")
	value := "  пароль 🔑 \nline two\t�  \n"
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root, "data/bound.json", append(encoded, '\n'))
	writeFixture(t, root, "empty.json", []byte(`""`))
	writeFixture(t, root, "path.json", []byte(`"missing:."`))
	argv := []string{"run-app", "--fixture-application", "", "$(KNOWN)", "$$", "--value-file", "with space", "\"'\n"}
	args := append([]string{"--fixture-launch", root,
		"--value-file", "BOUND=" + vaultVolume + "/data/bound.json",
		"--value-file", "EMPTY=" + vaultVolume + "/empty.json",
		"--value-file", "PATH=" + vaultVolume + "/path.json", "--"}, argv...)
	cmd := launcherCommand(t, directory, args...)
	cmd.Env = []string{"PATH=/should-not-be-searched", "BOUND=old", "EMPTY=old", "PRESERVED= one=two \n"}
	assertApplication(t, cmd, directory, argv, map[string]string{
		"PATH": "missing:.", "BOUND": value, "EMPTY": "", "PRESERVED": " one=two \n",
	})
}

func TestLaunchCLIPassesExactRelativePathWithoutBindings(t *testing.T) {
	directory := t.TempDir()
	linkApplication(t, directory, "run-app")
	argv := []string{"./run-app", "--fixture-application", ""}
	cmd := launcherCommand(t, directory, append([]string{"--fixture-cli", "--"}, argv...)...)
	cmd.Env = []string{"PRESERVED=from image"}
	assertApplication(t, cmd, directory, argv, map[string]string{"PRESERVED": "from image"})
}

func TestLaunchUsesFinalEmptyPathAsWorkingDirectory(t *testing.T) {
	directory := t.TempDir()
	linkApplication(t, directory, "run-app")
	argv := []string{"run-app", "--fixture-application"}
	cmd := launcherCommand(t, directory, append([]string{"--fixture-cli", "--"}, argv...)...)
	cmd.Env = []string{"PATH="}
	assertApplication(t, cmd, directory, argv, map[string]string{"PATH": ""})
}

func TestLaunchRefusesInvalidBindingsBeforeExec(t *testing.T) {
	root := t.TempDir()
	directory := t.TempDir()
	const marker = "sensitive-diagnostic-marker"
	executable := linkApplication(t, directory, marker)
	const sensitiveFilename = marker + ".json"
	writeFixture(t, root, "good.json", []byte(`"actual value"`))
	writeFixture(t, root, "extra.json", []byte(`"`+marker+`" "extra"`))
	writeFixture(t, root, sensitiveFilename, []byte(`"`+marker+`\u0000"`))
	writeFixture(t, root, "null.json", []byte(`null`))
	writeFixture(t, root, "object.json", []byte(`{"value":"`+marker+`"}`))
	writeFixture(t, root, "utf8.json", []byte{'"', 0xff, '"'})
	writeFixture(t, root, "surrogate.json", []byte(`"\uD800"`))
	writeFixture(t, root, "nested/other.json", []byte(`"elsewhere"`))
	writeFixture(t, root, "huge.json", bytes.Repeat([]byte{' '}, maxValueFileBytes+1))
	writeFixture(t, root, "oversize-env.json", []byte(`"`+strings.Repeat("a", min(maxValueBytes+1, maxExecStringPages*os.Getpagesize()))+`"`))
	if err := unix.Mkfifo(filepath.Join(root, "fifo.json"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "good.json"), filepath.Join(root, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "nested"), filepath.Join(root, "linked-dir")); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, binding, message string
	}{
		{"missing", "MISSING=" + vaultVolume + "/missing.json", errReadValue.Error()},
		{"extra JSON", "BOUND=" + vaultVolume + "/extra.json", errValueFormat.Error()},
		{"nul", "BOUND=" + vaultVolume + "/" + sensitiveFilename, errValueFormat.Error()},
		{"null", "BOUND=" + vaultVolume + "/null.json", errValueFormat.Error()},
		{"non-string", "BOUND=" + vaultVolume + "/object.json", errValueFormat.Error()},
		{"invalid UTF-8", "BOUND=" + vaultVolume + "/utf8.json", errValueFormat.Error()},
		{"unpaired surrogate", "BOUND=" + vaultVolume + "/surrogate.json", errValueFormat.Error()},
		{"not a regular file", "BOUND=" + vaultVolume + "/nested", errReadValue.Error()},
		{"fifo", "BOUND=" + vaultVolume + "/fifo.json", errReadValue.Error()},
		{"symlink", "BOUND=" + vaultVolume + "/link.json", errReadValue.Error()},
		{"intermediate symlink", "BOUND=" + vaultVolume + "/linked-dir/other.json", errReadValue.Error()},
		{"path escapes root", "BOUND=" + vaultVolume + "/../" + sensitiveFilename, "invalid value-file binding"},
		{"path has a different root", "BOUND=/app/" + sensitiveFilename, "invalid value-file binding"},
		{"path confuses prefix", "BOUND=" + vaultVolume + "-other/" + sensitiveFilename, "invalid value-file binding"},
		{"invalid environment name", "value=" + vaultVolume + "/good.json", "invalid value-file binding"},
		{"too large on disk", "BOUND=" + vaultVolume + "/huge.json", errValueSize.Error()},
		{"too large for exec", "BOUND=" + vaultVolume + "/oversize-env.json", errValueSize.Error()},
		{"duplicate variable", "INITIAL=" + vaultVolume + "/missing.json", "duplicate value-file binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := launcherCommand(t, directory, "--fixture-launch", root,
				"--value-file", "INITIAL="+vaultVolume+"/good.json", "--value-file", tc.binding,
				"--", executable, "--fixture-application", marker)
			cmd.Env = []string{"PRESERVED=" + marker}
			requireLaunchFailure(t, cmd, tc.message, marker)
		})
	}
}

func TestLaunchCLIFailsClosedForMalformedArgv(t *testing.T) {
	directory := t.TempDir()
	const marker = "sensitive-diagnostic-marker"
	for _, argv := range [][]string{nil, {marker}, {"--"}, {"--", "", marker}, {"--value-file=" + marker, "--", marker}} {
		cmd := launcherCommand(t, directory, append([]string{"--fixture-cli"}, argv...)...)
		requireLaunchFailure(t, cmd, "invalid launch arguments", marker)
	}
}

func TestLaunchDoesNotFallBackToShell(t *testing.T) {
	directory := t.TempDir()
	const name = "sensitive-diagnostic-marker"
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte("printf 'unexpected shell execution'"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, executable := range []string{path, name} {
		cmd := launcherCommand(t, directory, "--fixture-cli", "--", executable)
		cmd.Env = []string{"PATH=" + directory}
		requireLaunchFailure(t, cmd, "unsupported executable format", name)
	}
}

func launcherCommand(t *testing.T, directory string, args ...string) *exec.Cmd {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cleanup := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cleanup)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = directory
	return cmd
}

func linkApplication(t *testing.T, directory, name string) string {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, name)
	if err := os.Symlink(bin, path); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFixture(t *testing.T, root, path string, value []byte) {
	t.Helper()
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, value, 0600); err != nil {
		t.Fatal(err)
	}
}

func assertApplication(t *testing.T, cmd *exec.Cmd, cwd string, argv []string, env map[string]string) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("launcher process: %v: %s", err, out)
	}
	var got applicationReport
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("invalid application report: %v: %s", err, out)
	}
	want := applicationReport{PID: cmd.Process.Pid, Cwd: cwd, Argv: argv, Env: env}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("application report = %+v, want %+v", got, want)
	}
}

func requireLaunchFailure(t *testing.T, cmd *exec.Cmd, message, sensitive string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), message) || strings.Contains(stderr.String(), sensitive) {
		t.Fatalf("launch error = %v, stdout = %q, stderr = %q; want safe diagnostic containing %q", err, stdout.String(), stderr.String(), message)
	}
}
