// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
)

// The release builder sets this from the exact commit it archives. The build
// runs outside Git and must not pick up the checkout's branch or dirty state.
var clientRevision = "development"

type clientVersion struct {
	GitCommit string `json:"gitCommit"`
	Platform  string `json:"platform"`
	GoVersion string `json:"goVersion"`
}

func runVersion(args []string, mode helpMode, stdout, stderr io.Writer) int {
	var output string
	flags := flag.NewFlagSet("version", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	client := flags.Bool("client", true, "")
	flags.StringVar(&output, "o", "table", "")
	flags.StringVar(&output, "output", "table", "")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return showHelp([]string{"version"}, mode, stdout, stderr)
	}
	if err != nil || flags.NArg() != 0 || !*client || (output != "table" && output != "json") {
		fmt.Fprintln(stderr, "Use version [--client] [-o table|json] to inspect this CLI.")
		return 2
	}

	v := clientVersion{
		GitCommit: clientRevision,
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		GoVersion: runtime.Version(),
	}
	if output == "json" {
		err = json.NewEncoder(stdout).Encode(struct {
			Client clientVersion `json:"clientVersion"`
		}{v})
	} else {
		_, err = fmt.Fprintf(stdout, "Iori client: %s (%s, %s)\n", v.GitCommit, v.Platform, v.GoVersion)
	}
	if err != nil {
		fmt.Fprintln(stderr, "Cannot write the Iori client version.")
		return 1
	}
	return 0
}
