// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"slices"
	"strings"
)

type commandFlags struct {
	*flag.FlagSet
	help string
}

func newCommandFlags(command string) *commandFlags {
	return &commandFlags{flag.NewFlagSet(command, flag.ContinueOnError), "iori " + command + " --help"}
}

func (f *commandFlags) argumentError(message string) error {
	return fmt.Errorf("%s. Use %s", message, f.help)
}

func (f *commandFlags) validateOutput(output string, formats ...string) error {
	if slices.Contains(formats, output) {
		return nil
	}
	return f.argumentError("invalid output format. Choose -o " + strings.Join(formats, ", -o "))
}

func (f *commandFlags) parse(args []string) error {
	positionals, err := f.parseArgs(args, false)
	if err == nil && len(positionals) != 0 {
		return f.argumentError("unexpected positional argument")
	}
	return err
}

// A flag before -- may take a separate value. A flag-shaped value can be
// passed with =. Keep bound values and errors from Value.Set out of diagnostics.
func (f *commandFlags) parseArgs(args []string, interspersed bool) ([]string, error) {
	var positionals []string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--":
			return append(positionals, args...), nil
		case len(arg) < 2 || arg[0] != '-':
			positionals = append(positionals, arg)
			if !interspersed {
				return append(positionals, args...), nil
			}
			continue
		}

		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg[1:], "-"), "=")
		option := f.Lookup(name)
		if option == nil {
			if name == "h" || name == "help" {
				return positionals, flag.ErrHelp
			}
			// An unknown name can itself be a mispositioned secret.
			return positionals, f.argumentError("unknown flag")
		}
		if !hasValue {
			if boolean, ok := option.Value.(interface{ IsBoolFlag() bool }); ok && boolean.IsBoolFlag() {
				value = "true"
			} else {
				if len(args) == 0 || startsFlag(args[0]) {
					return positionals, f.argumentError("flag " + flagSpelling(name) + " requires a value")
				}
				value, args = args[0], args[1:]
			}
		}
		if err := f.Set(name, value); err != nil {
			return positionals, f.argumentError("invalid value for " + flagSpelling(name))
		}
	}
	return positionals, nil
}

func flagSpelling(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

func startsFlag(arg string) bool {
	if len(arg) < 2 || arg[0] != '-' {
		return false
	}
	// Signed numbers and durations can be separate values.
	magnitude := strings.TrimPrefix(arg[1:], ".")
	return magnitude == "" || magnitude[0] < '0' || magnitude[0] > '9'
}
