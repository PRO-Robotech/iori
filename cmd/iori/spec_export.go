// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func parseSpecExport(cmd *command, flags *commandFlags, args []string) (command, error) {
	singleStringFlag(flags, "env", &cmd.envID)
	singleStringFlag(flags, "revision", &cmd.revision)
	singleStringFlag(flags, "out-file", &cmd.outFile)
	names, err := flags.parseArgs(args, true)
	if err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "json"); err != nil {
		return *cmd, err
	}
	if !profileName.MatchString(cmd.profile) {
		return *cmd, flags.argumentError("invalid Iori profile name")
	}
	if len(names) > 0 {
		if cmd.envID != "" {
			return *cmd, flags.argumentError("use either a positional environment reference or --env")
		}
		cmd.envID = positionalEnvironmentID(names)
	} else {
		cmd.envID = resourceArgument("env", cmd.envID)
	}
	if !jwsv1.ValidEnvironmentID(cmd.envID) {
		return *cmd, flags.argumentError("specify one environment as env/ENV_ID, env ENV_ID or --env ENV_ID")
	}
	if cmd.revision != "" {
		cmd.sourceRevision = parseRevisionNumber(resourceArgument("revision", cmd.revision))
		if cmd.sourceRevision == 0 {
			return *cmd, flags.argumentError("invalid Iori revision")
		}
	}
	return *cmd, nil
}

func runSpecExport(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	session, code, err := profileClient(ctx, cmd.profile, boundReads)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()

	var snapshot *ioriv1.SpecSnapshot
	var meta ioriclient.ResponseMeta
	if cmd.sourceRevision > 0 {
		snapshot, meta, err = session.client.GetSpecRevision(ctx, cmd.envID, cmd.sourceRevision)
	} else {
		var view *ioriv1.EnvironmentView
		view, meta, err = session.client.GetEnvironment(ctx, cmd.envID)
		snapshot = view.GetCurrent()
	}
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	if snapshot == nil {
		fmt.Fprintf(stderr, "No declaration is available for env/%s. Check iori describe env/%s.\n", cmd.envID, cmd.envID)
		return 5
	}
	raw, err := encodeExportedSpec(snapshot)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return 1
	}
	defer clear(raw)
	if cmd.outFile != "" {
		if err := savePrivateSpec(cmd.outFile, raw); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	} else if n, err := stdout.Write(raw); err != nil || n != len(raw) {
		fmt.Fprintln(stderr, "cannot write the Iori declaration")
		return 1
	}
	revision := snapshot.GetRevision()
	if _, err := fmt.Fprintf(stderr, "Iori declaration env/%s revision %d.\n", cmd.envID, revision); err != nil {
		return 1
	}
	if cmd.sourceRevision == 0 {
		if _, err := fmt.Fprintf(stderr, "Use --if-revision %d when applying edits to this declaration.\n", revision); err != nil {
			return 1
		}
	}
	return 0
}

func encodeExportedSpec(snapshot *ioriv1.SpecSnapshot) ([]byte, error) {
	declaration := snapshot.GetSpec()
	normalized, err := spec.NormalizeV1(declaration, snapshot.GetNormalizationVersion())
	if err != nil || normalized.Digest != snapshot.GetSpecDigest() || !proto.Equal(normalized.Spec, declaration) {
		return nil, errors.New("cannot verify the saved Iori declaration")
	}
	raw, err := ioriclient.EncodeSpec(declaration)
	if err != nil {
		return nil, err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil && pretty.Len() < declarationFileLimit {
		clear(raw)
		return append(pretty.Bytes(), '\n'), nil
	}
	clear(pretty.Bytes())
	if len(raw) < declarationFileLimit {
		raw = append(raw, '\n')
	}
	return raw, nil
}

// Publishing the same declaration again is safe. An existing unrelated or
// unprotected file must never be replaced, even if an earlier call was interrupted.
func savePrivateSpec(path string, raw []byte) error {
	if path == "" || os.IsPathSeparator(path[len(path)-1]) {
		return errors.New("invalid --out-file path")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return errors.New("invalid --out-file path")
	}
	err = trustedfile.CreatePrivate(path, raw)
	if errors.Is(err, trustedfile.ErrExists) {
		existing, readErr := trustedfile.Read(path, len(raw), true)
		defer clear(existing)
		if readErr == nil && bytes.Equal(raw, existing) {
			return nil
		}
		return errors.New("--out-file already exists with different contents or protections. Choose a new path")
	}
	if err != nil {
		return errors.New("cannot save a private declaration in --out-file")
	}
	return nil
}
