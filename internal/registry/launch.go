// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ErrInvalidLaunch means the config digest or launch vector could not be verified.
var ErrInvalidLaunch = errors.New("invalid OCI launch plan")

// ResolveOCIArgv derives the literal argv for a renderer from the full config
// blob of an independently verified platform manifest. It verifies the raw
// blob against the config digest and uses the same rules as CheckManifest.
// A nil override keeps that part of the image config.
func ResolveOCIArgv(raw []byte, configDigest string, command, args *ioriv1.StringValues) ([]string, error) {
	if len(raw) == 0 || len(raw) > maxOCIBody || configDigest != ociDigest(raw) {
		return nil, ErrInvalidLaunch
	}
	image, valid := decodeOCIObject(raw)
	if !valid {
		return nil, ErrInvalidLaunch
	}
	commandOverride, commandOK := launchValues(command)
	argsOverride, argsOK := launchValues(args)
	if !commandOK || !argsOK || (commandOverride != nil && len(commandOverride.Values) == 0) {
		return nil, ErrInvalidLaunch
	}
	argv, ok := ociLaunchArgv(image["config"], commandOverride, argsOverride)
	if !ok {
		return nil, ErrInvalidLaunch
	}
	return argv, nil
}

func ociLaunchArgv(raw json.RawMessage, commandOverride, argsOverride *stringValues) ([]string, bool) {
	var config map[string]json.RawMessage
	if len(raw) != 0 && (json.Unmarshal(raw, &config) != nil || config == nil) {
		return nil, false
	}
	command, commandOK := ociLaunchPart(config["Entrypoint"], commandOverride)
	args, argsOK := ociLaunchPart(config["Cmd"], argsOverride)
	if !commandOK || !argsOK {
		return nil, false
	}
	argv := slices.Concat(command, args)
	if len(argv) == 0 || argv[0] == "" {
		return nil, false
	}
	return argv, true
}

func ociLaunchPart(raw json.RawMessage, override *stringValues) ([]string, bool) {
	var values []string
	if len(raw) != 0 && !bytes.Equal(raw, []byte("null")) {
		var elements []json.RawMessage
		if err := json.Unmarshal(raw, &elements); err != nil {
			return nil, false
		}
		values = make([]string, len(elements))
		for i, element := range elements {
			if bytes.Equal(element, []byte("null")) || json.Unmarshal(element, &values[i]) != nil || strings.ContainsRune(values[i], 0) {
				return nil, false
			}
			// encoding/json replaces a lone escaped surrogate with U+FFFD.
			// Reject that replacement while preserving a literal U+FFFD.
			if strings.ContainsRune(values[i], utf8.RuneError) {
				if _, err := jcs.Transform(element); err != nil {
					return nil, false
				}
			}
		}
	}
	if override != nil {
		for _, value := range override.Values {
			if strings.ContainsRune(value, 0) {
				return nil, false
			}
		}
		return override.Values, true
	}
	return values, true
}
