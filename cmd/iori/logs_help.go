// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"strings"
)

const logsWindowUsage = " [--since 5m | --start UNIX --end UNIX] [--limit N]"

const logsEnvironmentUsage = " [--source app|ingress|build|db] [--database REQUEST_ID]" + logsWindowUsage + " [-f|--follow] [-o text|json]"

const logsUsage = `  iori logs env ID` + logsEnvironmentUsage + `
  iori logs env/ID` + logsEnvironmentUsage + `
  iori logs app --env ID` + logsWindowUsage + `
  iori logs ingress --env ID` + logsWindowUsage + `
  iori logs build --env ID` + logsWindowUsage + `
  iori logs db --env ID --database REQUEST_ID` + logsWindowUsage

func showLogsHelp(args []string, inside bool, stdout, stderr io.Writer) int {
	prefix := "iori "
	if inside {
		prefix = ""
	}
	topic := ""
	if len(args) != 0 && !strings.HasPrefix(args[0], "-") {
		topic = args[0]
	}
	shortForm := topic == "env" || strings.HasPrefix(topic, "env/")
	if !shortForm && topic != "" && !validLogSource(topic) {
		fmt.Fprintf(stderr, "Unknown logs help topic. Use %slogs --help.\n", prefix)
		return 2
	}
	fmt.Fprintln(stdout, "Read an environment's logs or follow new events.")
	showEnvReferenceHelp(stdout, inside)
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Usage:")
	for line := range strings.SplitSeq(logsUsage, "\n") {
		form := strings.TrimPrefix(line, "  iori logs ")
		if topic == "" || strings.HasPrefix(form, "env ") || strings.HasPrefix(form, "env/") || strings.HasPrefix(form, topic+" ") {
			fmt.Fprintln(stdout, "  "+prefix+"logs "+form)
		}
	}
	fmt.Fprintln(stdout, "\nThe env ID and env/ID forms default to app logs and text output. Use -o json or --output json for the API page.")
	fmt.Fprintln(stdout, "After context use --app app/NAME, use logs env/NAME. Log reads follow the resolved environment ID.")
	fmt.Fprintln(stdout, "The source --env ID form always prints JSON.")
	fmt.Fprintf(stdout, "For database logs, pass the REQUEST ID from %sget databases --env ID or use --database database/SOURCE_ID.\n", prefix)
	fmt.Fprintln(stdout, "The database/SOURCE_ID form also reads the selected environment to find its request ID.")
	fmt.Fprintln(stdout, "Use database/SOURCE_ID for describe and wait.")
	fmt.Fprintln(stdout, "Use --since up to 15m (default 5m), or supply both Unix-second bounds. The end is exclusive.")
	fmt.Fprintln(stdout, "Use --limit from 1 to 100 (default 100).")
	fmt.Fprintln(stdout, "Use -f or --follow with env ID or env/ID and text output. Set the initial history with --since.")
	if inside {
		fmt.Fprintln(stdout, "Press Enter to stop following in the attached terminal and return to the console. Ctrl-C exits the console.")
	} else {
		fmt.Fprintln(stdout, "Press Ctrl-C to stop following.")
	}
	if inside {
		fmt.Fprintln(stdout, "The console uses its installed profile.")
	} else {
		fmt.Fprintln(stdout, "Use --profile NAME to select a saved profile.")
	}
	fmt.Fprintln(stdout, "\nExamples:")
	if validLogSource(topic) {
		database := ""
		if topic == "db" {
			database = " --database orders"
		}
		fmt.Fprintf(stdout, "  %slogs env/ID --source %s%s --since 2m\n", prefix, topic, database)
		fmt.Fprintf(stdout, "  %slogs %s --env ID%s -o json\n", prefix, topic, database)
	} else {
		fmt.Fprintf(stdout, "  %slogs env ID --since 2m\n", prefix)
		fmt.Fprintf(stdout, "  %slogs env/ID -f --since 30s\n", prefix)
		fmt.Fprintf(stdout, "  %slogs env/ID --source ingress --limit 20\n", prefix)
		fmt.Fprintf(stdout, "  %slogs env ID --source db --database orders -o json\n", prefix)
		if !shortForm {
			fmt.Fprintf(stdout, "  %slogs build --env ID -o json\n", prefix)
		}
	}
	return 0
}
