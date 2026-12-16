// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	catalogMigrator        = "/usr/local/bin/kaname-migrator"
	catalogMigratorDSN     = "postgres://kaname_migrator@kaname-postgres-rw.prt-kaname.svc:5432/kaname?sslmode=verify-full&sslrootcert=/etc/kaname/postgres-ca/ca.crt&sslcert=/etc/kaname/postgres-tls/migrator/tls.crt&sslkey=/etc/kaname/postgres-tls/migrator/tls.key"
	catalogExecutorDSN     = "postgres://kaname_role_writer@kaname-postgres-rw.prt-kaname.svc:5432/kaname?sslmode=verify-full&sslrootcert=/etc/kaname/postgres-ca/ca.crt&sslcert=/etc/kaname/postgres-tls/role-writer/tls.crt&sslkey=/etc/kaname/postgres-tls/role-writer/tls.key"
	catalogExecutorEnv     = "KANAME_EXECUTOR_DSN"
	catalogFederationFile  = "initial-federation.json"
	catalogPublicationFile = "publication.json"
	catalogVerifiedFile    = "verified-publication.json"
	catalogOutputLimit     = 4 << 10
	catalogFederationLimit = 16 << 10
)

var (
	catalogErrCommand = errors.New("Kaname migrator failed")
	catalogErrOutput  = errors.New("Kaname migrator exceeded the public output limit")
	catalogProjector  = regexp.MustCompile(`^granteffect/v[1-9][0-9]*$`)
)

type catalogConfig struct {
	workDir, ownerDir, delivery string
	migratorDSN, executorDSN    string
	federationSHA, bootstrapSHA string
}

type catalogRunner func(ctx context.Context, args, env []string, stdout io.Writer) error

type catalogPublication struct {
	work     *os.Root
	delivery string
	env      []string
	run      catalogRunner
}

type catalogBootstrap struct {
	Action    string `json:"action"`
	Revision  int64  `json:"revision"`
	Digest    string `json:"digest"`
	CatalogID string `json:"catalog_id"`
}

type catalogVerified struct {
	Action   string          `json:"action"`
	Revision int64           `json:"revision"`
	Digest   string          `json:"digest"`
	Identity catalogIdentity `json:"identity"`
}

type catalogIdentity struct {
	ModelID          string
	CatalogID        string
	ProjectorVersion string
}

func (i *catalogIdentity) UnmarshalJSON(raw []byte) error {
	type identity catalogIdentity
	return receiptDecode(raw, (*identity)(i), "ModelID", "CatalogID", "ProjectorVersion")
}

// RunCatalog publishes the first Kaname catalog or completes its enrollment.
func RunCatalog(ctx context.Context, args []string) error {
	config := catalogConfig{
		workDir: "/work", ownerDir: "/owner", delivery: os.Getenv("DELIVERY"),
		migratorDSN: os.Getenv("MIGRATOR_DSN"), executorDSN: os.Getenv(catalogExecutorEnv),
		federationSHA: os.Getenv("INITIAL_FEDERATION_SHA256"), bootstrapSHA: os.Getenv("BOOTSTRAP_PUBLIC_KEY_SHA256"),
	}
	return runCatalog(ctx, args, config, catalogRunMigrator)
}

func runCatalog(ctx context.Context, args []string, config catalogConfig, runner catalogRunner) error {
	if len(args) != 1 || (args[0] != "publish" && args[0] != "complete") {
		return errors.New("expected the publish or complete catalog phase")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	work, err := os.OpenRoot(config.workDir)
	if err != nil {
		return errors.New("could not open the Kaname publication workspace")
	}
	defer work.Close()
	raw, err := receiptReadFile(work, "mode", 32)
	if err != nil {
		return errors.New("could not read the Kaname catalog publication mode")
	}
	mode := strings.TrimRight(string(raw), "\n")
	if mode != "unpublished" && mode != "published" && mode != "sealed" {
		return errors.New("invalid Kaname catalog publication mode")
	}
	complete := args[0] == "complete"
	if !complete && mode == "sealed" {
		return nil
	}

	var federation string
	if complete {
		federation, err = catalogFederation(config.ownerDir, config.federationSHA)
		if err != nil {
			return err
		}
	}
	if config.migratorDSN != catalogMigratorDSN || (mode != "sealed" && config.executorDSN != catalogExecutorDSN) {
		return errors.New("expected the Kaname catalog PostgreSQL mTLS profile")
	}
	publication := catalogPublication{work: work, delivery: config.delivery, run: runner,
		env: []string{"MIGRATOR_DSN=" + config.migratorDSN}}
	if mode == "sealed" {
		return publication.verifyAndRecord(ctx, nil)
	}
	publication.env = append(publication.env, catalogExecutorEnv+"="+config.executorDSN)
	if !filepath.IsAbs(config.delivery) {
		return errors.New("expected the Kaname catalog manifest directory")
	}
	if !complete {
		return publication.publish(ctx, mode)
	}
	if !receiptSHA256.MatchString(config.bootstrapSHA) {
		return errors.New("invalid Kaname bootstrap public key SHA-256")
	}
	return publication.complete(ctx, federation, config.bootstrapSHA)
}

func (p catalogPublication) publish(ctx context.Context, mode string) error {
	if mode == "unpublished" {
		if err := p.prepare(ctx); err != nil {
			return err
		}
	}
	raw, err := p.capture(ctx, "bootstrap-publication", "--manifest-dir", p.delivery)
	if err != nil {
		return err
	}
	publication, err := catalogDecodeBootstrap(raw)
	if err != nil {
		return err
	}
	if err := catalogWriteJSON(p.work, catalogPublicationFile, publication); err != nil {
		return err
	}
	if err := p.enroll(ctx, publication, "enroll-credential-writers"); err != nil {
		return err
	}
	return p.enroll(ctx, publication, "enroll-user-unblock")
}

func (p catalogPublication) prepare(ctx context.Context) error {
	// A retry can see the committed first publication while the Pod still has
	// its original unpublished mode. The bootstrap transaction below checks
	// that the publication and the delivered manifests are identical.
	active, err := p.verify(ctx)
	if err == nil {
		if active.Revision != 1 {
			return errors.New("the active Kaname catalog has advanced past its first publication")
		}
		return nil
	}
	if !errors.Is(err, catalogErrCommand) {
		return err
	}
	if err := p.command(ctx, io.Discard, "bootstrap", "--runtime-role", "kaname_runtime", "--manifest-dir", p.delivery); err != nil {
		return err
	}
	if err := p.command(ctx, io.Discard, "activate", "--manifest-dir", p.delivery); err != nil {
		// Activation can commit even when the command reports a failure.
		if err := p.command(ctx, io.Discard, "verify", "--manifest-dir", p.delivery); err != nil {
			return err
		}
	}
	return p.command(ctx, io.Discard, "apply-module-roles", "--gen1", "--manifest-dir", p.delivery)
}

func (p catalogPublication) complete(ctx context.Context, federation, bootstrapSHA string) error {
	raw, err := receiptReadFile(p.work, catalogPublicationFile, catalogOutputLimit)
	if err != nil {
		return err
	}
	publication, err := catalogDecodeBootstrap(raw)
	if err != nil {
		return err
	}
	if err := p.enroll(ctx, publication, "enroll-service-account-writers", "--bootstrap-pem-sha256", bootstrapSHA); err != nil {
		return err
	}
	if err := p.enroll(ctx, publication, "enroll-module-seed"); err != nil {
		return err
	}
	args := publication.flags()
	if federation != "" {
		args = append(args, "--initial-federation-file", federation)
	}
	if err := p.command(ctx, io.Discard, "stage-module-seed", append(args, "--manifest-dir", p.delivery)...); err != nil {
		return err
	}
	return p.verifyAndRecord(ctx, &publication)
}

func (p catalogPublication) enroll(ctx context.Context, publication catalogBootstrap, action string, extra ...string) error {
	args := []string{"--runtime-role", "kaname_runtime", "--executor-role", "kaname_role_writer",
		"--executor-dsn-from-env", catalogExecutorEnv, "--expected-catalog", publication.CatalogID}
	args = append(args, publication.flags()...)
	return p.command(ctx, io.Discard, action, append(args, extra...)...)
}

func (p catalogBootstrap) flags() []string {
	return []string{"--full", "--publication", "--expected-revision", "1", "--expected-digest", p.Digest}
}

func catalogDecodeBootstrap(raw []byte) (catalogBootstrap, error) {
	var publication catalogBootstrap
	if receiptDecode(raw, &publication, "action", "revision", "digest", "catalog_id") != nil ||
		publication.Action != "bootstrap-publication" || publication.Revision != 1 ||
		!receiptDigest.MatchString(publication.Digest) || !receiptSHA256.MatchString(publication.CatalogID) {
		return catalogBootstrap{}, errors.New("Kaname publication did not produce the first catalog receipt")
	}
	return publication, nil
}

func (p catalogPublication) verify(ctx context.Context) (catalogVerified, error) {
	raw, err := p.capture(ctx, "verify-full", "--publication")
	if err != nil {
		return catalogVerified{}, err
	}
	var active catalogVerified
	if receiptDecode(raw, &active, "action", "revision", "digest", "identity") != nil ||
		active.Action != "verify-full" || active.Revision < 1 || !receiptDigest.MatchString(active.Digest) ||
		!receiptSHA256.MatchString(active.Identity.CatalogID) || !receiptSHA256.MatchString(active.Identity.ModelID) ||
		!catalogProjector.MatchString(active.Identity.ProjectorVersion) {
		return catalogVerified{}, errors.New("Kaname did not return a valid active catalog verification")
	}
	return active, nil
}

func (p catalogPublication) verifyAndRecord(ctx context.Context, publication *catalogBootstrap) error {
	active, err := p.verify(ctx)
	if err != nil {
		return err
	}
	if publication != nil && (active.Revision != publication.Revision || active.Digest != publication.Digest ||
		active.Identity.CatalogID != publication.CatalogID) {
		return errors.New("the active Kaname catalog differs from its first publication receipt")
	}
	return catalogWriteJSON(p.work, catalogVerifiedFile, active)
}

func catalogFederation(ownerDir, expectedSHA string) (string, error) {
	owner, err := os.OpenRoot(ownerDir)
	if err != nil {
		return "", errors.New("could not open the Kaname publication owner directory")
	}
	defer owner.Close()
	if expectedSHA == "" {
		if _, err := owner.Lstat(catalogFederationFile); errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", errors.New("initial federation requires an owner-approved SHA-256")
	}
	if !receiptSHA256.MatchString(expectedSHA) {
		return "", errors.New("invalid owner-approved Kaname initial federation SHA-256")
	}
	raw, err := receiptReadFile(owner, catalogFederationFile, catalogFederationLimit)
	if err != nil {
		return "", errors.New("could not read the owner-approved Kaname initial federation")
	}
	sum := sha256.Sum256(raw)
	var document map[string]json.RawMessage
	if hex.EncodeToString(sum[:]) != expectedSHA || receiptDecode(raw, &document) != nil {
		return "", errors.New("the Kaname initial federation is invalid or does not match its SHA-256")
	}
	return filepath.Join(ownerDir, catalogFederationFile), nil
}

func catalogWriteJSON(work *os.Root, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return errors.New("could not encode the Kaname catalog receipt")
	}
	return receiptWriteFile(work, name, append(raw, '\n'))
}

type catalogOutput struct {
	buffer   bytes.Buffer
	overflow bool
}

func (b *catalogOutput) Write(data []byte) (int, error) {
	if len(data) > catalogOutputLimit-b.buffer.Len() {
		b.overflow = true
		return 0, catalogErrOutput
	}
	return b.buffer.Write(data)
}

func (p catalogPublication) capture(ctx context.Context, action string, args ...string) ([]byte, error) {
	var output catalogOutput
	err := p.command(ctx, &output, action, args...)
	if output.overflow {
		return nil, catalogErrOutput
	}
	return output.buffer.Bytes(), err
}

func (p catalogPublication) command(ctx context.Context, stdout io.Writer, action string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := p.run(ctx, append([]string{"authority-bundle", action}, args...), p.env, stdout)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %s", catalogErrCommand, action)
	}
	return nil
}

func catalogRunMigrator(ctx context.Context, args, env []string, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, catalogMigrator, args...)
	cmd.Env = env
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	return cmd.Run()
}
