// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var (
	catalogTestDigest    = "sha256:" + strings.Repeat("b", 64)
	catalogTestID        = strings.Repeat("c", 64)
	catalogTestBootstrap = fmt.Sprintf("{\"action\":\"bootstrap-publication\",\"revision\":1,\"digest\":%q,\"catalog_id\":%q}\n", catalogTestDigest, catalogTestID)
)

func catalogTestVerified(revision int, catalog string) string {
	return fmt.Sprintf("{\"action\":\"verify-full\",\"revision\":%d,\"digest\":%q,\"identity\":{\"ModelID\":%q,\"CatalogID\":%q,\"ProjectorVersion\":\"granteffect/v2\"}}\n",
		revision, catalogTestDigest, strings.Repeat("e", 64), catalog)
}

func catalogTestWrite(t *testing.T, dir, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func catalogTestConfig(t *testing.T, mode string) catalogConfig {
	t.Helper()
	config := catalogConfig{workDir: t.TempDir(), ownerDir: t.TempDir(), delivery: "/etc/kaname/manifests",
		migratorDSN: catalogMigratorDSN, executorDSN: catalogExecutorDSN, bootstrapSHA: strings.Repeat("a", 64)}
	catalogTestWrite(t, config.workDir, "mode", mode+"\n")
	return config
}

func catalogTestPin(contents string) string {
	sum := sha256.Sum256([]byte(contents))
	return hex.EncodeToString(sum[:])
}

type catalogTestCommand struct {
	args   []string
	stdout string
	err    error
}

func catalogTestEnroll(action string, extra ...string) catalogTestCommand {
	args := []string{action, "--runtime-role", "kaname_runtime", "--executor-role", "kaname_role_writer",
		"--executor-dsn-from-env", "KANAME_EXECUTOR_DSN", "--expected-catalog", catalogTestID,
		"--full", "--publication", "--expected-revision", "1", "--expected-digest", catalogTestDigest}
	return catalogTestCommand{args: append(args, extra...)}
}

func catalogTestRunner(t *testing.T, sealed bool, commands ...catalogTestCommand) catalogRunner {
	t.Helper()
	var called int
	t.Cleanup(func() {
		if called != len(commands) {
			t.Errorf("invoked %d commands, expected %d", called, len(commands))
		}
	})
	return func(_ context.Context, args, env []string, stdout io.Writer) error {
		if called >= len(commands) {
			t.Fatalf("unexpected command %v", args)
		}
		command := commands[called]
		called++
		if !slices.Equal(args, append([]string{"authority-bundle"}, command.args...)) {
			t.Fatalf("command %d: got %v, expected authority-bundle %v", called, args, command.args)
		}
		wantEnv := []string{"MIGRATOR_DSN=" + catalogMigratorDSN}
		if !sealed {
			wantEnv = append(wantEnv, "KANAME_EXECUTOR_DSN="+catalogExecutorDSN)
		}
		if !slices.Equal(env, wantEnv) {
			t.Fatal("migrator did not receive the scoped mTLS environment")
		}
		if command.stdout != "" {
			if _, err := io.WriteString(stdout, command.stdout); err != nil {
				return err
			}
		}
		return command.err
	}
}

func catalogTestCheckFile(t *testing.T, dir, name, expected string) {
	t.Helper()
	path := filepath.Join(dir, name)
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != expected {
		t.Fatalf("unexpected contents of %s: %v", name, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected owner-only permissions for %s", name)
	}
}

func catalogTestAbsent(t *testing.T, dir, name string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected %s after a failed phase: %v", name, err)
	}
}

func TestCatalogPublishesAndCompletesTheFirstRevision(t *testing.T) {
	config := catalogTestConfig(t, "unpublished")
	verified := catalogTestVerified(1, catalogTestID)
	failed := errors.New("migrator returned a confidential payload")
	publish := catalogTestRunner(t, false,
		catalogTestCommand{args: []string{"verify-full", "--publication"}, err: failed},
		catalogTestCommand{args: []string{"bootstrap", "--runtime-role", "kaname_runtime", "--manifest-dir", config.delivery}},
		catalogTestCommand{args: []string{"activate", "--manifest-dir", config.delivery}, err: failed},
		catalogTestCommand{args: []string{"verify", "--manifest-dir", config.delivery}},
		catalogTestCommand{args: []string{"apply-module-roles", "--gen1", "--manifest-dir", config.delivery}},
		catalogTestCommand{args: []string{"bootstrap-publication", "--manifest-dir", config.delivery}, stdout: catalogTestBootstrap},
		catalogTestEnroll("enroll-credential-writers"), catalogTestEnroll("enroll-user-unblock"),
	)
	if err := runCatalog(t.Context(), []string{"publish"}, config, publish); err != nil {
		t.Fatal(err)
	}
	catalogTestCheckFile(t, config.workDir, catalogPublicationFile, catalogTestBootstrap)

	const federation = "{\"module\":\"iori-controller-installation\"}\n"
	for _, mode := range []string{"disabled", "pinned"} {
		t.Run(mode, func(t *testing.T) {
			config := catalogTestConfig(t, "unpublished")
			catalogTestWrite(t, config.workDir, catalogPublicationFile, catalogTestBootstrap)
			stageArgs := []string{"stage-module-seed", "--full", "--publication", "--expected-revision", "1",
				"--expected-digest", catalogTestDigest}
			if mode == "pinned" {
				config.federationSHA = catalogTestPin(federation)
				catalogTestWrite(t, config.ownerDir, catalogFederationFile, federation)
				stageArgs = append(stageArgs, "--initial-federation-file", filepath.Join(config.ownerDir, catalogFederationFile))
			}
			stageArgs = append(stageArgs, "--manifest-dir", config.delivery)
			complete := catalogTestRunner(t, false,
				catalogTestEnroll("enroll-service-account-writers", "--bootstrap-pem-sha256", config.bootstrapSHA),
				catalogTestEnroll("enroll-module-seed"),
				catalogTestCommand{args: stageArgs},
				catalogTestCommand{args: []string{"verify-full", "--publication"}, stdout: verified},
			)
			if err := runCatalog(t.Context(), []string{"complete"}, config, complete); err != nil {
				t.Fatal(err)
			}
			catalogTestCheckFile(t, config.workDir, catalogVerifiedFile, verified)
		})
	}
}

func TestCatalogRetriesUseTheCommittedPublication(t *testing.T) {
	for _, mode := range []string{"unpublished", "published"} {
		t.Run(mode, func(t *testing.T) {
			config := catalogTestConfig(t, mode)
			var commands []catalogTestCommand
			if mode == "unpublished" {
				commands = append(commands, catalogTestCommand{args: []string{"verify-full", "--publication"},
					stdout: catalogTestVerified(1, catalogTestID)})
			}
			commands = append(commands,
				catalogTestCommand{args: []string{"bootstrap-publication", "--manifest-dir", config.delivery}, stdout: catalogTestBootstrap},
				catalogTestEnroll("enroll-credential-writers"), catalogTestEnroll("enroll-user-unblock"))
			if err := runCatalog(t.Context(), []string{"publish"}, config, catalogTestRunner(t, false, commands...)); err != nil {
				t.Fatal(err)
			}
			catalogTestCheckFile(t, config.workDir, catalogPublicationFile, catalogTestBootstrap)
		})
	}
	t.Run("sealed", func(t *testing.T) {
		config := catalogTestConfig(t, "sealed")
		config.executorDSN = ""
		const federation = "{\"module\":\"iori-controller-installation\"}\n"
		config.federationSHA = catalogTestPin(federation)
		catalogTestWrite(t, config.ownerDir, catalogFederationFile, federation)
		if err := runCatalog(t.Context(), []string{"publish"}, config, catalogTestRunner(t, true)); err != nil {
			t.Fatal(err)
		}
		current := catalogTestVerified(2, strings.Repeat("d", 64))
		if err := runCatalog(t.Context(), []string{"complete"}, config, catalogTestRunner(t, true,
			catalogTestCommand{args: []string{"verify-full", "--publication"}, stdout: current})); err != nil {
			t.Fatal(err)
		}
		catalogTestAbsent(t, config.workDir, catalogPublicationFile)
		catalogTestCheckFile(t, config.workDir, catalogVerifiedFile, current)
	})
}

func TestCatalogChecksFederationBeforeRunningMigrator(t *testing.T) {
	const approved = "{\"module\":\"iori-controller-installation\"}\n"
	duplicate := `{"module":"iori-controller-installation","module":"other"}`
	oversized := approved + strings.Repeat(" ", catalogFederationLimit)
	for _, c := range []struct{ name, body, pin string }{
		{"missing", "", catalogTestPin(approved)},
		{"unpinned", approved, ""},
		{"changed", approved + "\n", catalogTestPin(approved)},
		{"malformed", duplicate, catalogTestPin(duplicate)},
		{"oversized", oversized, catalogTestPin(oversized)},
	} {
		for _, mode := range []string{"published", "sealed"} {
			t.Run(mode+"/"+c.name, func(t *testing.T) {
				config := catalogTestConfig(t, mode)
				config.federationSHA = c.pin
				if mode == "published" {
					catalogTestWrite(t, config.workDir, catalogPublicationFile, catalogTestBootstrap)
				}
				if c.body != "" {
					catalogTestWrite(t, config.ownerDir, catalogFederationFile, c.body)
				}
				if err := runCatalog(t.Context(), []string{"complete"}, config, catalogTestRunner(t, mode == "sealed")); err == nil || !strings.Contains(err.Error(), "initial federation") {
					t.Fatalf("expected federation check to prevent owner commands, got %v", err)
				}
				catalogTestAbsent(t, config.workDir, catalogVerifiedFile)
			})
		}
	}
}

func TestCatalogRejectsUntrustedOutputAndConfidentialErrors(t *testing.T) {
	for name, malformed := range map[string]string{
		"duplicate":        strings.Replace(catalogTestBootstrap, `"revision":1`, `"revision":2,"revision":1`, 1),
		"not first":        strings.Replace(catalogTestBootstrap, `"revision":1`, `"revision":2`, 1),
		"unexpected field": strings.Replace(catalogTestBootstrap, `"revision":1`, `"revision":1,"password":"confidential"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			config := catalogTestConfig(t, "published")
			runner := catalogTestRunner(t, false,
				catalogTestCommand{args: []string{"bootstrap-publication", "--manifest-dir", config.delivery}, stdout: malformed})
			if err := runCatalog(t.Context(), []string{"publish"}, config, runner); err == nil || strings.Contains(err.Error(), "confidential") {
				t.Fatal("untrusted bootstrap receipt was accepted or exposed")
			}
			catalogTestAbsent(t, config.workDir, catalogPublicationFile)
		})
	}
	t.Run("oversized output", func(t *testing.T) {
		config := catalogTestConfig(t, "published")
		large := catalogTestBootstrap + strings.Repeat(" ", catalogOutputLimit)
		runner := func(_ context.Context, _, _ []string, stdout io.Writer) error {
			_, err := io.Copy(stdout, io.LimitReader(strings.NewReader(large), int64(len(large))))
			return err
		}
		if err := runCatalog(t.Context(), []string{"publish"}, config, runner); !errors.Is(err, catalogErrOutput) {
			t.Fatalf("expected the output limit, got %v", err)
		}
		catalogTestAbsent(t, config.workDir, catalogPublicationFile)
	})
	t.Run("confidential child error", func(t *testing.T) {
		config := catalogTestConfig(t, "published")
		runner := catalogTestRunner(t, false, catalogTestCommand{
			args:   []string{"bootstrap-publication", "--manifest-dir", config.delivery},
			stdout: "confidential child stdout", err: errors.New("migrator failed with postgres://user:confidential@host/database"),
		})
		if err := runCatalog(t.Context(), []string{"publish"}, config, runner); !errors.Is(err, catalogErrCommand) ||
			strings.Contains(err.Error(), "confidential") || strings.Contains(err.Error(), "postgres://") {
			t.Fatal("migrator failure was accepted or exposed")
		}
		catalogTestAbsent(t, config.workDir, catalogPublicationFile)
	})
	t.Run("verification differs from the first publication", func(t *testing.T) {
		config := catalogTestConfig(t, "published")
		catalogTestWrite(t, config.workDir, catalogPublicationFile, catalogTestBootstrap)
		runner := catalogTestRunner(t, false,
			catalogTestEnroll("enroll-service-account-writers", "--bootstrap-pem-sha256", config.bootstrapSHA),
			catalogTestEnroll("enroll-module-seed"),
			catalogTestCommand{args: []string{"stage-module-seed", "--full", "--publication", "--expected-revision", "1",
				"--expected-digest", catalogTestDigest, "--manifest-dir", config.delivery}},
			catalogTestCommand{args: []string{"verify-full", "--publication"}, stdout: catalogTestVerified(1, strings.Repeat("f", 64))},
		)
		if err := runCatalog(t.Context(), []string{"complete"}, config, runner); err == nil {
			t.Fatal("accepted verification for the wrong catalog")
		}
		catalogTestAbsent(t, config.workDir, catalogVerifiedFile)
	})
}
