// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

func vaultCommand(name string) (kind, action string, ok bool) {
	kind, action, found := strings.Cut(name, " ")
	return kind, action, found && (kind == "secret" || kind == "config")
}

func catalogFlags(flags *commandFlags, page *ioriclient.CatalogPage) {
	flags.Func("page-size", "page size", func(raw string) error {
		number, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || number < 0 || number > 100 || strconv.FormatInt(number, 10) != raw {
			return errors.New("invalid Iori catalog page size")
		}
		size := int32(number)
		page.Size = &size
		return nil
	})
	flags.Func("page-token", "page cursor", func(token string) error {
		page.Token = &token
		return nil
	})
}

func parseVaultCommand(cmd *command, flags *commandFlags, args []string, kind, action string) (command, error) {
	var version string
	switch action {
	case "list", "create":
		flags.StringVar(&cmd.envID, "env", "", "environment ID")
	case "confirm-registration":
		flags.StringVar(&cmd.operationID, "operation", "", "successful Create operation ID")
	default:
		flags.StringVar(&cmd.vaultID, kind, "", "Vault item ID")
	}
	switch action {
	case "list":
		catalogFlags(flags, &cmd.catalogPage)
	case "confirm-registration":
	case "get":
		if kind == "config" {
			flags.BoolVar(&cmd.includeValues, "include-values", false, "read exact Config values")
			flags.StringVar(&cmd.outFile, "out-file", "", "new protected file for values")
		}
	case "read":
		if kind != "secret" {
			return *cmd, errors.New("unknown Iori subcommand. Use iori config --help")
		}
		flags.StringVar(&version, "version", "", "exact Secret version")
		flags.StringVar(&cmd.outFile, "out-file", "", "new protected file for values")
	case "create", "update", "delete":
		flags.StringVar(&cmd.intentFile, "intent-file", "", "mutation recovery file")
		if action != "delete" {
			flags.StringVar(&cmd.valuesFile, "values-file", "", "protected file with the full values document")
		}
		if action == "create" {
			flags.StringVar(&cmd.vaultName, "name", "", "Vault item name")
		} else {
			flags.StringVar(&version, "expected-version", "", "current Vault item version")
		}
	default:
		return *cmd, fmt.Errorf("unknown Iori subcommand. Use iori %s --help", kind)
	}
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "json"); err != nil {
		return *cmd, err
	}
	var emptyFile bool
	flags.Visit(func(f *flag.Flag) {
		if (f.Name == "intent-file" || f.Name == "out-file") && f.Value.String() == "" {
			emptyFile = true
		}
	})
	if emptyFile {
		return *cmd, errors.New("an explicit Iori file flag requires a path")
	}
	if action == "confirm-registration" {
		if !ids.IsValid(cmd.operationID, "ior") {
			return *cmd, errors.New("invalid Iori Create operation ID")
		}
		return *cmd, nil
	}
	cmd.envID = resourceArgument("env", cmd.envID)
	cmd.vaultID = resourceArgument(kind, cmd.vaultID)
	if (action == "list" || action == "create") && !validPromotionEnvironmentID(cmd.envID) {
		return *cmd, errors.New("invalid Iori environment ID")
	}
	if action != "list" && action != "create" && !vaultinput.ValidItemID(kind, cmd.vaultID) {
		return *cmd, errors.New("invalid Iori Vault item ID")
	}
	if action == "read" || action == "update" || action == "delete" {
		number, err := strconv.ParseInt(version, 10, 64)
		if err != nil || number <= 0 || strconv.FormatInt(number, 10) != version {
			return *cmd, errors.New("invalid Iori Vault item version")
		}
		cmd.vaultVersion = number
	}
	if (action == "create" || action == "update") && cmd.valuesFile == "" {
		return *cmd, errors.New("Iori Vault mutation requires a values file")
	}
	if (action == "read" && cmd.outFile == "") || (action == "get" && cmd.includeValues != (cmd.outFile != "")) {
		return *cmd, errors.New("Iori Vault values require a new output file")
	}
	return *cmd, nil
}
