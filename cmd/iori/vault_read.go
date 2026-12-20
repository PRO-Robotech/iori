// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func runVaultRead(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	kind, action, _ := strings.Cut(cmd.name, " ")
	mode := singleExchange
	if action == "list" || (action == "get" && !cmd.includeValues) {
		// Pin the initiating subject and OAuth client for every metadata GET.
		mode = boundReads
	}
	byName := action == "list" && validContextName(cmd.envID)
	ctx, session, scope, code := openResourceSession(ctx, cmd.profile, mode, byName, stderr)
	if code != 0 {
		return code
	}
	client := session.client
	defer client.CloseIdleConnections()
	if byName {
		id, meta, err := resolveContextEnvironment(ctx, client, scope, cmd.envID)
		if err != nil {
			return reportContextNameError(stderr, meta, err)
		}
		cmd.envID = id
	}
	var err error
	var output *vaultValueOutput
	if action == "read" || cmd.includeValues {
		output, err = reserveVaultValueOutput(cmd.outFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		defer output.discard()
	}
	var result proto.Message
	var metadata ioriclient.ResponseMeta
	var values map[string]string
	switch action {
	case "list":
		result, metadata, err = client.ListVaultItems(ctx, kind, cmd.envID, cmd.catalogPage)
	case "get":
		var item *ioriv1.VaultItemMetadata
		item, values, metadata, err = client.GetVaultItem(ctx, kind, cmd.vaultID, cmd.includeValues)
		result = item
		if kind == "config" {
			result = &ioriv1.GetConfigResponse{Config: item}
		}
	case "read":
		var item *ioriv1.VaultItemMetadata
		item, values, metadata, err = client.ReadVaultSecret(ctx, cmd.vaultID, cmd.vaultVersion)
		result = &ioriv1.ReadSecretValueResponse{Secret: item}
	}
	if err != nil {
		writeRequestError(stderr, metadata, err)
		return ioriclient.ExitCode(err)
	}
	if output != nil {
		if err := output.save(values); err != nil {
			fmt.Fprintln(stderr, "cannot write the Iori Vault values file")
			return 1
		}
	}
	if cmd.output == "json" {
		err = writeResult(stdout, cmd.name, result)
	} else {
		err = writeCatalogResult(stdout, stderr, cmd, result)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}

type vaultValueOutput struct {
	root  *os.Root
	file  *os.File
	info  os.FileInfo
	name  string
	saved bool
}

func reserveVaultValueOutput(path string) (*vaultValueOutput, error) {
	unsafe := errors.New("cannot create a protected Iori Vault values file")
	name := filepath.Base(path)
	if path == "" || name == "." || name == ".." || os.IsPathSeparator(path[len(path)-1]) {
		return nil, unsafe
	}
	directory := filepath.Dir(path)
	trusted, err := trustedfile.OpenDirectory(directory)
	if err != nil {
		return nil, unsafe
	}
	defer trusted.Close()
	trustedInfo, err := trusted.Stat()
	if err != nil {
		return nil, unsafe
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, unsafe
	}
	// The path may change between opens. Create only in the pinned, trusted directory.
	rootInfo, err := root.Stat(".")
	if err != nil || !os.SameFile(trustedInfo, rootInfo) {
		_ = root.Close()
		return nil, unsafe
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		_ = root.Close()
		if errors.Is(err, os.ErrExist) {
			return nil, errors.New("Iori Vault values file already exists")
		}
		return nil, unsafe
	}
	info, err := file.Stat()
	output := &vaultValueOutput{root: root, file: file, info: info, name: name}
	if err != nil || !info.Mode().IsRegular() || file.Chmod(0600) != nil {
		output.discard()
		return nil, unsafe
	}
	return output, nil
}

func (o *vaultValueOutput) save(values map[string]string) error {
	if !o.hasProtectedDestination() {
		return errors.New("Iori Vault values destination changed")
	}
	if err := json.NewEncoder(o.file).Encode(values); err != nil {
		return err
	}
	if err := o.file.Sync(); err != nil {
		return err
	}
	if err := o.file.Close(); err != nil {
		return err
	}
	if !o.hasProtectedDestination() {
		return errors.New("Iori Vault values destination changed")
	}
	o.saved = true
	return nil
}

func (o *vaultValueOutput) hasProtectedDestination() bool {
	current, err := o.root.Lstat(o.name)
	return err == nil && o.info != nil && os.SameFile(current, o.info) && current.Mode().Perm() == 0600
}

func (o *vaultValueOutput) discard() {
	defer o.root.Close()
	if o.saved {
		return
	}
	defer o.file.Close()
	if current, err := o.root.Lstat(o.name); err == nil && o.info != nil && os.SameFile(current, o.info) {
		_ = o.root.Remove(o.name)
	}
}
