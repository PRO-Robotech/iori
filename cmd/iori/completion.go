// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

const contextSelectionFlags = "--account --app --project"
const appCreationFlags = "--confirm-grant --env-name --intent-file --name --output --plan --project --reserve-only --timeout -o"
const envCreationFlags = "--app --intent-file --name --output --reserve-only -o"
const eventFlags = "--env --for --output --page-size --page-token -o"
const creationSwitches = "--plan --reserve-only"
const imageImportFlags = "--app --example --source"
const notesRenderStages = "application migration order"
const notesRenderFlags = "--config --config-version --database-env --image --out-file --output --secret --secret-version --stage -o"
const databaseMigrationActions = "approve preview"
const databaseMigrationPreviewFlags = "--env --output -o"
const databaseMigrationApproveFlags = "--decision-id --env --output --target-digest -o"
const adminWebCheckFlags = "--component --env --expect-marker --note-ref --notes-token-file"

// Only fixed words are eligible. No lookup of IDs, user profiles or files.
// The local shell and the attached console share the application vocabulary.
func completionWords(attached bool) map[string]string {
	words := map[string]string{
		"":          "account app apply audit auth config context copy create database delete deploy describe env events get grant help image logs member operation project promote resume rollback secret spec start status stop top version wait",
		"account":   "create status",
		"app":       "create list",
		"audit":     "list",
		"auth":      "login status",
		"config":    "confirm-registration create delete get list update",
		"context":   "clear current use",
		"copy":      "app env",
		"create":    "app env",
		"database":  "migration",
		"describe":  "app database env",
		"env":       "assign create list",
		"get":       "account accounts app apps assignment config configs databases env envs events grant grants member project projects revision revisions secret secrets",
		"grant":     "create revoke",
		"image":     "import",
		"logs":      "app build db env ingress",
		"member":    "invite status",
		"operation": "get",
		"project":   "create status",
		"secret":    "confirm-registration create delete get list read update",
		"spec":      "export history render show validate",
		"top":       "env database",
	}
	if attached {
		words[""] += " exit put web workload"
		words["project"] += " grant list"
		words["web"] = "check"
		words["workload"] = "get grant revoke"
	} else {
		words[""] += " admin completion profile"
		words["admin"] = "attach"
		words["completion"] = "bash"
		words["auth"] += " recover register verify-email"
		words["profile"] = "set"
	}
	// Local setup and prompt controls do not have help topics.
	words["help"] = strings.Join(slices.DeleteFunc(strings.Fields(words[""]), func(word string) bool {
		return word == "put" || word == "exit" || word == "help" || word == "admin"
	}), " ")
	return words
}

// Apply a unique match or the shared prefix. Return a menu only when the
// current prefix cannot be extended. Never include the input in the menu.
func consoleCompletion(line string) (string, string) {
	line = strings.TrimLeft(line, " \t")
	if strings.HasPrefix(line, "iori ") {
		line = strings.TrimLeft(line[5:], " \t")
	}
	verb, prefix, found := strings.Cut(line, " ")
	if !found {
		verb, prefix = "", verb
	}
	prefix = strings.TrimLeft(prefix, " \t")
	words := completionWords(true)[verb]
	subcommand, tail, hasTail := strings.Cut(prefix, " ")
	if verb == "events" {
		words, prefix = resourceFlagCompletion(prefix, eventFlags, "")
	} else if hasTail {
		prefix = strings.TrimLeft(tail, " \t")
		switch verb + " " + subcommand {
		case "web check":
			fields := strings.Fields(prefix)
			if prefix == "" || strings.HasSuffix(prefix, " ") || strings.HasSuffix(prefix, "\t") {
				fields = append(fields, "")
			}
			words = ""
			if len(fields)%2 == 1 {
				words = adminWebCheckFlags
				prefix = fields[len(fields)-1]
			}
		case "context use":
			words = contextSelectionFlags
		case "app create", "create app":
			words, prefix = resourceFlagCompletion(prefix, appCreationFlags, creationSwitches)
		case "env create", "create env":
			words, prefix = resourceFlagCompletion(prefix, envCreationFlags, creationSwitches)
		case "get events":
			words, prefix = resourceFlagCompletion(prefix, eventFlags, "")
		case "help create":
			words = "app env"
		case "database migration":
			words = databaseMigrationActions
			if action, tail, found := strings.Cut(prefix, " "); found {
				prefix = strings.TrimLeft(tail, " \t")
				switch action {
				case "preview":
					words = databaseMigrationPreviewFlags
				case "approve":
					words = databaseMigrationApproveFlags
				default:
					words = ""
				}
			}
		case "image import":
			words = imageImportFlags
			if example, found := strings.CutPrefix(prefix, "--example "); found {
				prefix = strings.TrimLeft(example, " \t")
				words = imageImportNotesExample
			}
		case "spec render":
			words = imageImportNotesExample
			if rest, ok := strings.CutPrefix(prefix, imageImportNotesExample+" "); ok {
				words = ""
				target, rest, hasTarget := strings.Cut(strings.TrimLeft(rest, " \t"), " ")
				if hasTarget && strings.HasPrefix(target, "env/") {
					words, prefix = notesRenderCompletion(rest)
				}
			}
		default:
			words = ""
		}
	}
	var matches []string
	for _, word := range strings.Fields(words) {
		if strings.HasPrefix(word, prefix) {
			matches = append(matches, word)
		}
	}
	switch len(matches) {
	case 0:
		return "", ""
	case 1:
		return matches[0][len(prefix):] + " ", ""
	}
	slices.Sort(matches)
	common := matches[0]
	for !strings.HasPrefix(matches[len(matches)-1], common) {
		common = common[:len(common)-1]
	}
	if len(common) > len(prefix) {
		return common[len(prefix):], ""
	}
	return "", strings.Join(matches, "  ")
}

func resourceFlagCompletion(tail, flags, switches string) (string, string) {
	fields := strings.Fields(tail)
	if len(fields) == 0 || strings.HasSuffix(tail, " ") || strings.HasSuffix(tail, "\t") {
		fields = append(fields, "")
	}
	prefix := fields[len(fields)-1]
	known := strings.Fields(flags)
	boolean := strings.Fields(switches)
	var needsValue bool
	for _, word := range fields[:len(fields)-1] {
		if needsValue {
			needsValue = false
			continue
		}
		name, _, inline := strings.Cut(word, "=")
		if !slices.Contains(known, name) {
			return "", prefix
		}
		needsValue = !inline && !slices.Contains(boolean, name)
	}
	if needsValue {
		return "", prefix
	}
	return flags, prefix
}

func notesRenderCompletion(tail string) (string, string) {
	fields := strings.Fields(tail)
	if len(fields) == 0 || strings.HasSuffix(tail, " ") || strings.HasSuffix(tail, "\t") {
		fields = append(fields, "")
	}
	prefix := fields[len(fields)-1]
	previous := ""
	flags := strings.Fields(notesRenderFlags)
	for _, word := range fields[:len(fields)-1] {
		if previous != "" {
			previous = ""
			continue
		}
		name, _, inline := strings.Cut(word, "=")
		if !slices.Contains(flags, name) {
			return "", prefix
		}
		if !inline {
			previous = name
		}
	}
	switch previous {
	case "":
		return notesRenderFlags, prefix
	case "--stage":
		return notesRenderStages, prefix
	default:
		return "", prefix
	}
}

func runCompletion(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") ||
		len(args) == 2 && args[0] == "bash" && (args[1] == "--help" || args[1] == "-h") {
		return showHelp([]string{"completion"}, localHelp, stdout, stderr)
	}
	if len(args) != 1 || args[0] != "bash" {
		fmt.Fprintln(stderr, "Usage: iori completion bash")
		return 2
	}
	words := completionWords(false)
	keys := make([]string, 0, len(words))
	for key := range words {
		if key != "" {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	// Bash expands compgen -W arguments. Use literal words and prefix
	// comparisons only, never evaluate a command line or invoke the CLI.
	var script strings.Builder
	script.WriteString(`# Bash completion for Iori
_iori_complete() {
    local cur="${COMP_WORDS[COMP_CWORD]}" word choices='' previous='' flags='' switches='' start=0 i
    COMPREPLY=()
    case "${COMP_WORDS[1]-}:${COMP_WORDS[2]-}" in
        events:*) flags='` + eventFlags + ` --profile'; start=2 ;;
        get:events) flags='` + eventFlags + ` --profile'; start=3 ;;
        app:create|create:app) flags='` + appCreationFlags + ` --profile'; switches='` + creationSwitches + `'; start=3 ;;
        env:create|create:env) flags='` + envCreationFlags + ` --profile'; switches='--reserve-only'; start=3 ;;
    esac
    if (( start > 0 && COMP_CWORD >= start )); then
        for (( i = start; i < COMP_CWORD; i++ )); do
            word="${COMP_WORDS[i]}"
            if [[ -n $previous ]]; then
                previous=''
            elif [[ " $flags " != *" ${word%%=*} "* ]]; then
                return 0
            elif [[ $word != *=* && " $switches " != *" $word "* ]]; then
                previous="$word"
            fi
        done
        if [[ -z $previous ]]; then
            choices="$flags"
        fi
    elif (( COMP_CWORD >= 5 )) && [[ ${COMP_WORDS[1]} == spec && ${COMP_WORDS[2]} == render && ${COMP_WORDS[3]} == notes && ${COMP_WORDS[4]} == env/* ]]; then
        for (( i = 5; i < COMP_CWORD; i++ )); do
            word="${COMP_WORDS[i]}"
            if [[ -n $previous ]]; then
                previous=''
            elif [[ " ` + notesRenderFlags + ` " != *" ${word%%=*} "* ]]; then
                return 0
            elif [[ $word != *=* ]]; then
                previous="$word"
            fi
        done
        case "$previous" in
            '') choices='` + notesRenderFlags + `' ;;
            --stage) choices='` + notesRenderStages + `' ;;
        esac
    else
        case "$COMP_CWORD" in
        1) choices='` + words[""] + `' ;;
        2) case "${COMP_WORDS[1]}" in
`)
	for _, key := range keys {
		fmt.Fprintf(&script, "            %s) choices='%s' ;;\n", key, words[key])
	}
	script.WriteString(`           esac ;;
        3) if [[ ${COMP_WORDS[1]} == context && ${COMP_WORDS[2]} == use ]]; then
               choices='` + contextSelectionFlags + `'
           elif [[ ${COMP_WORDS[1]} == help && ${COMP_WORDS[2]} == create ]]; then
               choices='` + words["create"] + `'
           elif [[ ${COMP_WORDS[1]} == database && ${COMP_WORDS[2]} == migration ]]; then
               choices='` + databaseMigrationActions + `'
           elif [[ ${COMP_WORDS[1]} == image && ${COMP_WORDS[2]} == import ]]; then
               choices='` + imageImportFlags + `'
           elif [[ ${COMP_WORDS[1]} == spec && ${COMP_WORDS[2]} == render ]]; then
               choices='` + imageImportNotesExample + `'
           elif [[ ${COMP_WORDS[1]} == admin && ${COMP_WORDS[2]} == attach ]]; then
               choices='--port auth console register'
           fi ;;
        4) if [[ ${COMP_WORDS[1]} == image && ${COMP_WORDS[2]} == import && ${COMP_WORDS[3]} == --example ]]; then
               choices='` + imageImportNotesExample + `'
           elif [[ ${COMP_WORDS[1]} == database && ${COMP_WORDS[2]} == migration && ${COMP_WORDS[3]} == preview ]]; then
               choices='` + databaseMigrationPreviewFlags + ` --profile'
           elif [[ ${COMP_WORDS[1]} == database && ${COMP_WORDS[2]} == migration && ${COMP_WORDS[3]} == approve ]]; then
               choices='` + databaseMigrationApproveFlags + ` --profile'
           elif [[ ${COMP_WORDS[1]} == admin && ${COMP_WORDS[2]} == attach && ${COMP_WORDS[3]} == auth ]]; then
               choices='recover register verify-email'
           fi ;;
        5) if [[ ${COMP_WORDS[1]} == admin && ${COMP_WORDS[2]} == attach && ${COMP_WORDS[3]} == --port ]]; then
               choices='auth console register'
           fi ;;
        6) if [[ ${COMP_WORDS[1]} == admin && ${COMP_WORDS[2]} == attach && ${COMP_WORDS[3]} == --port && ${COMP_WORDS[5]} == auth ]]; then
               choices='recover register verify-email'
           fi ;;
        esac
    fi
    for word in $choices; do
        if [[ $word == "$cur"* ]]; then
            COMPREPLY+=("$word")
        fi
    done
    return 0
}
complete -F _iori_complete iori
`)
	if _, err := io.WriteString(stdout, script.String()); err != nil {
		fmt.Fprintln(stderr, "Could not write Bash completion.")
		return 1
	}
	return 0
}
