// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const adminConsoleVerbs = "version help --help -h exit put get events describe wait top account member grant auth context app env create copy delete spec operation status logs deploy apply rollback promote stop start resume secret config image web project workload audit database"
const adminConsoleSubcommands = "create status invite revoke login list get assign validate history show export render update delete import grant probe resume read confirm-registration --help -h"
const adminConsoleGetResources = "account accounts member project projects grant grants app apps application applications env envs environment environments assignment revision revisions events database databases db secret secrets config configs"

// Echo known CLI syntax and typed resource IDs. Free-form arguments and
// sensitive values (for example --email and --page-token) remain hidden.
func adminConsoleVisiblePrefix(line []byte) int {
	text := string(line)
	var verb, resource, value string
	var grantBindingSeen bool
	var offset int
	for offset < len(text) {
		if text[offset] == ' ' || text[offset] == '\t' {
			offset++
			continue
		}
		end := strings.IndexAny(text[offset:], " \t")
		if end == -1 {
			end = len(text) - offset
		}
		word := text[offset : offset+end]
		partial := offset+end == len(text)
		switch {
		case verb == "":
			if !adminConsoleWord(word, "iori "+adminConsoleVerbs, partial) {
				return offset
			}
			switch word {
			case "iori":
			case "events":
				verb, resource = "get", "events"
			default:
				verb = word
			}
		case value != "":
			if !adminConsoleValue(word, value, partial) {
				return offset
			}
			value = ""
		case strings.HasPrefix(word, "-"):
			flag, arg, inline := strings.Cut(word, "=")
			var ok bool
			value, ok = adminConsoleEchoFlag(verb, resource, flag, partial && !inline)
			if !ok {
				return offset
			}
			if inline {
				if !adminConsoleValue(arg, value, partial) {
					return offset + len(flag) + 1
				}
				value = ""
			}
		case verb == "get" || verb == "describe" || verb == "wait":
			if resource != "" {
				if !adminConsoleValue(word, adminConsoleResourceID(resource), partial) {
					return offset
				}
				resource = "-"
				break
			}
			kind, id, qualified := strings.Cut(word, "/")
			if !adminConsoleWord(kind, adminConsoleGetResources, partial && !qualified) {
				return offset
			}
			resource = kind
			if qualified {
				if !adminConsoleValue(id, adminConsoleResourceID(kind), partial) {
					return offset + len(kind) + 1
				}
				resource = "-"
			}
		case verb == "top" && resource == "" && (word == "database" || word == "db" || strings.HasPrefix(word, "database/") || strings.HasPrefix(word, "db/")):
			kind, id, qualified := strings.Cut(word, "/")
			if qualified && !databaseidentity.ValidSourceID(id) {
				return offset + len(kind) + 1
			}
			resource = "database"
			if qualified {
				resource = "-"
			}
		case consoleEnvTarget(verb) && resource == "env":
			if !adminConsoleValue(word, "ien-", partial) {
				return offset
			}
			resource = "-"
		case consoleEnvTarget(verb) && resource == "":
			choices := "env env/"
			if verb == "top" {
				choices += " database database/ db db/"
			}
			if verb == "logs" {
				choices += " app ingress build db"
			}
			if id, qualified := strings.CutPrefix(word, "env/"); qualified {
				if !adminConsoleValue(id, "ien-", partial) {
					return offset + len("env/")
				}
			} else if !adminConsoleWord(word, choices, partial) {
				return offset
			}
			resource = word
		case verb == "copy" && resource == "":
			if !adminConsoleValue(word, "copy-source", partial) {
				return offset
			}
			resource = word
		case verb == "grant" && resource == "revoke" && !grantBindingSeen:
			id, qualified := strings.CutPrefix(word, "grant/")
			if !ids.IsValid(id, "acb") {
				if qualified {
					return offset + len("grant/")
				}
				if !partial || !strings.HasPrefix("grant/", word) {
					return offset
				}
			}
			grantBindingSeen = true
		case verb == "create" || verb == "help" && resource == "create":
			if !adminConsoleWord(word, "app env", partial) {
				return offset
			}
			// Reuse the creation display rules for the same flags and values.
			if word == "app" || word == "env" {
				verb, resource = word, "create"
			}
		case verb == "web" && resource == "":
			if !adminConsoleWord(word, "check", partial) {
				return offset
			}
			resource = word
		case verb == "spec" && resource == "" && word == "export":
			verb = "spec export"
		case verb == "spec" && resource == "render":
			if !adminConsoleWord(word, imageImportNotesExample, partial) {
				return offset
			}
			verb, resource = "spec render notes", ""
		case verb == "context" && resource == "":
			if !adminConsoleWord(word, "use current clear", partial) {
				return offset
			}
			resource = word
		case verb == "database" && resource == "" || verb == "help" && resource == "database":
			if !adminConsoleWord(word, "migration", partial) {
				return offset
			}
			resource = "database migration"
		case resource == "database migration":
			if !adminConsoleWord(word, databaseMigrationActions, partial) {
				return offset
			}
			resource = word
		case resource == "" && adminConsoleWord(verb, "account member grant auth app env spec operation secret config image project workload audit help", false):
			if !adminConsoleWord(word, adminConsoleSubcommands+" "+adminConsoleVerbs, partial) {
				return offset
			}
			resource = word
		default:
			return offset
		}
		offset += end
	}
	return offset
}

func adminConsoleWord(word, choices string, partial bool) bool {
	for _, candidate := range strings.Fields(choices) {
		if candidate == word || partial && strings.HasPrefix(candidate, word) {
			return true
		}
	}
	return false
}

func consoleEnvTarget(verb string) bool {
	switch verb {
	case "logs", "top", "status", "apply", "deploy", "start", "stop", "delete", "spec export", "spec render notes":
		return true
	}
	return false
}

func adminConsoleEchoFlag(verb, subcommand, flag string, partial bool) (string, bool) {
	name := strings.TrimLeft(flag, "-")
	if verb == "get" && subcommand == "events" && adminConsoleWord(flag, "--for", partial) {
		return "env-ref", true
	}
	if verb == "auth" && subcommand == "login" && adminConsoleWord(flag, "--acr", partial) {
		return "number", true
	}
	if verb == "database" {
		switch {
		case adminConsoleWord(flag, "--env", partial):
			return "env-ref", true
		case subcommand == "approve" && adminConsoleWord(flag, "--target-digest", partial):
			return "migration-target", true
		case subcommand == "approve" && adminConsoleWord(flag, "--decision-id", partial):
			return "migration-decision", true
		}
	}
	if verb == "wait" {
		switch {
		case adminConsoleWord(flag, "--for", partial):
			return "ready-condition", true
		case adminConsoleWord(flag, "--timeout", partial):
			return "duration", true
		}
	}
	if verb == "copy" {
		switch name {
		case "to":
			return "copy-parent", true
		case "from-env", "into":
			return "env-ref", true
		case "if-revision":
			return "number", true
		case "name", "env-name", "intent-file", "connections", "out-file":
			return "hidden", true
		case "reserve-only", "reuse-image", "copy-command":
			return "", true
		}
	}
	if verb == "delete" {
		switch {
		case adminConsoleWord(flag, "--app", partial):
			return "app-ref", true
		case adminConsoleWord(flag, "--if-revision", partial):
			return "number", true
		case adminConsoleWord(flag, "--confirm", partial):
			return "env-ref", true
		}
	}
	if verb == "spec export" && adminConsoleWord(flag, "--out-file", partial) {
		return "hidden", true
	}
	if verb == "spec render notes" {
		switch {
		case adminConsoleWord(flag, "--stage", partial):
			return "notes-stage", true
		case adminConsoleWord(flag, "--database-env", partial):
			return "env-ref", true
		case adminConsoleWord(flag, "--config", partial):
			return "config-ref", true
		case adminConsoleWord(flag, "--secret", partial):
			return "secret-ref", true
		case adminConsoleWord(flag, "--config-version --secret-version", partial):
			return "number", true
		case adminConsoleWord(flag, "--image --out-file", partial):
			return "hidden", true
		case adminConsoleWord(flag, "-o --output", partial):
			return "spec-format", true
		}
	}
	if (verb == "deploy" || verb == "apply") && adminConsoleWord(flag, "--if-empty", partial) {
		return "", true
	}
	if (verb == "deploy" || verb == "apply") && adminConsoleWord(flag, "--if-revision", partial) {
		return "number", true
	}
	if verb == "logs" && adminConsoleWord(flag, "--source", partial) {
		return "log-source", true
	}
	if verb == "image" && subcommand == "import" && adminConsoleWord(flag, "--example", partial) {
		return "image-example", true
	}
	if verb == "logs" && adminConsoleWord(flag, "--limit", partial) {
		return "number", true
	}
	if ((verb == "logs" || verb == "top") && adminConsoleWord(flag, "--since --step", partial)) ||
		(verb == "describe" && adminConsoleWord(flag, "--since", partial)) {
		return "duration", true
	}
	if verb == "describe" && adminConsoleWord(flag, "--observability", partial) {
		return "", true
	}
	if (verb == "describe" || verb == "top") && adminConsoleWord(flag, "--start --end", partial) {
		return "observation-time", true
	}
	if (verb == "top" || verb == "describe") && adminConsoleWord(flag, "--resources", partial) {
		return "", true
	}
	if verb == "env" && subcommand == "assign" {
		switch {
		case adminConsoleWord(flag, "--controller", partial):
			return "controller-id", true
		case adminConsoleWord(flag, "--expected-generation", partial):
			return "assignment-generation", true
		case adminConsoleWord(flag, "--expected-spec-revision", partial):
			return "spec-revision", true
		}
	}
	if (verb == "app" || verb == "env") && subcommand == "create" {
		switch {
		case adminConsoleWord(flag, "--reserve-only", partial):
			return "", true
		case verb == "app" && adminConsoleWord(flag, "--plan", partial):
			return "", true
		case verb == "app" && adminConsoleWord(flag, "--timeout", partial):
			return "duration", true
		case verb == "app" && (name == "name" || name == "env-name" || name == "confirm-grant"):
			return "hidden", true
		}
	}
	if verb == "grant" {
		switch {
		case subcommand == "create" && adminConsoleWord(flag, "--user", partial):
			return "grant-user", true
		case subcommand == "create" && adminConsoleWord(flag, "--role", partial):
			return "grant-role", true
		case (subcommand == "create" || subcommand == "revoke") && adminConsoleWord(flag, "--database", partial):
			return "grant-database", true
		case subcommand == "revoke" && adminConsoleWord(flag, "--confirm", partial):
			return "grant-binding", true
		}
	}
	if verb == "project" && subcommand == "grant" {
		if adminConsoleWord(flag, "--resume", partial) {
			return "project-grant-step", true
		}
		switch name {
		case "confirm":
			return "project-ref", true
		case "reservation":
			return "ior", true
		case "plan":
			return "", true
		}
		if partial && adminConsoleWord(flag, "--confirm --reservation --plan", true) {
			return "", true
		}
	}
	if verb == "get" || verb == "describe" || verb == "wait" || verb == "grant" || verb == "workload" || verb == "project" ||
		verb == "member" && subcommand == "invite" || (verb == "app" || verb == "env") && subcommand == "create" {
		switch name {
		case "account", "project", "app", "env":
			return name + "-ref", true
		}
	}
	if verb == "auth" && subcommand == "status" && name == "account" {
		return "account-ref", true
	}
	if verb == "context" && subcommand == "use" {
		switch name {
		case "account", "project":
			return name + "-ref", true
		}
	}
	if verb == "web" && subcommand == "check" {
		switch {
		case adminConsoleWord(flag, "--component", partial):
			return "component-id", true
		case adminConsoleWord(flag, "--expect-marker --notes-token-file --note-ref", partial):
			return "hidden", true
		}
	}
	if verb == "apply" || verb == "deploy" || verb == "stop" || verb == "start" {
		switch name {
		case "intent-file", "spec", "f", "filename", "write-precondition-file":
			return "hidden", true
		case "timeout":
			return "duration", true
		}
	}
	if consoleEnvTarget(verb) && name == "env" {
		return "env-ref", true
	}
	if verb == "resume" && name == "operation" {
		return "ior", true
	}
	switch name {
	case "account":
		return "acc", true
	case "project":
		return "prj", true
	case "app":
		return "iap-", true
	case "env", "from-env":
		return "ien-", true
	case "binding":
		if verb == "workload" {
			return "grant-binding", true
		}
		return "acb", true
	case "operation":
		return "iop", true
	case "id":
		return "ior", true
	case "revision", "to", "page-size", "callback-port":
		return "number", true
	case "o", "output":
		return "format", true
	case "help", "h", "wait", "watch", "no-browser", "registration", "vault":
		return "", true
	case "email", "page-token":
		return "hidden", true
	}
	return "", partial && adminConsoleWord(flag, "--account --project --app --env --from-env --binding --operation --id --revision --to --page-size --callback-port -o --output -h --help --wait --watch --no-browser --registration --vault --email --page-token", true)
}

func adminConsoleResourceID(kind string) string {
	switch getResourceKind(kind) {
	case "account":
		return "acc"
	case "member":
		return "usr"
	case "project":
		return "prj"
	case "grant":
		return "acb"
	case "app":
		return "iap-"
	case "env", "assignment":
		return "ien-"
	case "revision":
		return "number"
	case "secret":
		return "ise-"
	case "config":
		return "icf-"
	}
	return ""
}

func adminConsoleValue(word, kind string, partial bool) bool {
	switch kind {
	case "image-example":
		return adminConsoleWord(word, imageImportNotesExample, partial)
	case "migration-target":
		return workloaddelivery.ValidMaterialDigest(word) || partial && strings.HasPrefix("sha256:", word)
	case "migration-decision":
		return jwsv1.ValidJTI(word)
	case "notes-stage":
		return adminConsoleWord(word, notesRenderStages, partial)
	case "spec-format":
		return adminConsoleWord(word, "yaml json", partial)
	case "", "hidden":
		return false
	case "account-ref", "project-ref", "app-ref", "env-ref", "config-ref", "secret-ref":
		resource := strings.TrimSuffix(kind, "-ref")
		prefix := resource + "/"
		return partial && strings.HasPrefix(prefix, word) ||
			adminConsoleValue(strings.TrimPrefix(word, prefix), adminConsoleResourceID(resource), partial)
	case "copy-source":
		return adminConsoleValue(word, "app-ref", partial) || adminConsoleValue(word, "env-ref", partial)
	case "copy-parent":
		return adminConsoleValue(word, "app-ref", partial) || adminConsoleValue(word, "project-ref", partial)
	case "grant-user":
		return ids.IsValid(resourceArgument("member", word), "usr")
	case "grant-role":
		return teamGrantRoleID(word) != ""
	case "grant-database":
		return validTeamDatabaseReference(word)
	case "grant-binding":
		return ids.IsValid(resourceArgument("grant", word), "acb")
	case "component-id":
		return spec.ValidComponentID(word) || partial && strings.HasSuffix(word, "-") && spec.ValidComponentID(word+"a")
	case "controller-id":
		return ids.IsValid(word, "sva")
	case "spec-revision":
		return parseRevisionNumber(word) != 0
	case "assignment-generation":
		generation, err := strconv.ParseInt(word, 10, 64)
		return err == nil && generation >= 0 && generation < math.MaxInt64 && strconv.FormatInt(generation, 10) == word
	case "project-grant-step":
		return validAdminProjectGrantStep(word)
	case "log-source":
		return adminConsoleWord(word, "app ingress build db", partial)
	case "duration":
		digits := strings.TrimRight(word, "smh")
		return len(digits) > 0 && len(word)-len(digits) <= 1 && adminConsoleValue(digits, "number", partial)
	case "observation-time":
		return adminConsoleValue(word, "number", partial) || describeObservationSecond(word) > 0
	case "ready-condition":
		return adminConsoleWord(word, databaseReadyCondition, partial)
	case "format":
		return adminConsoleWord(word, "table wide name json", partial)
	case "number":
		return len(word) <= 19 && strings.IndexFunc(word, func(r rune) bool { return r < '0' || r > '9' }) < 0
	default:
		if partial && strings.HasPrefix(kind, word) {
			return true
		}
		body, ok := strings.CutPrefix(word, kind)
		return ok && (len(body) == 17 || partial && len(body) < 17) &&
			strings.IndexFunc(body, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefghjkmnpqrstvwxyz", r) }) < 0
	}
}
