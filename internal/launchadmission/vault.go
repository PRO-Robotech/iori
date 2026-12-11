// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gowebpki/jcs"
)

const maxVaultBindings = 32

var (
	vaultBindingName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	vaultLiteral     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
)

// VaultBindingTemplate serializes the observed KV version and value from a
// single Vault response. The query includes the approved version parameter.
func VaultBindingTemplate(query, key string) string {
	return fmt.Sprintf(`{{- with secret %q -}}{"kvVersion":{{ .Data.metadata.version | toJSON }},"value":{{ index .Data.data %q | toJSON }}}{{- end -}}`, query, key)
}

// bindingTemplates joins the version and file in each launcher argument to
// the same indexed Injector annotations. It returns the expected Agent
// template contents indexed by their exact destination.
func bindingTemplates(args []string, annotations map[string]string) (map[string]string, bool) {
	expected := make(map[string]string)
	usedAnnotations := make(map[string]bool)
	variables := make(map[string]bool)
	for len(args) >= 2 {
		if args[0] == "--" {
			return expected, args[1] != "" && noAdditionalTemplateAnnotations(annotations, usedAnnotations)
		}
		if args[0] != "--value-file" || len(expected) == maxVaultBindings {
			break
		}
		name, source, _ := strings.Cut(args[1], "=")
		version, destination, _ := strings.Cut(source, ":")
		number, err := strconv.ParseInt(version, 10, 64)
		file, inVolume := strings.CutPrefix(destination, secretsPath+"/")
		if !vaultBindingName.MatchString(name) || variables[name] || err != nil || number <= 0 ||
			strconv.FormatInt(number, 10) != version || !inVolume || !vaultLiteral.MatchString(file) || expected[destination] != "" {
			break
		}
		suffix := fmt.Sprintf("bind-%02d", len(expected))
		secretAnnotation := vaultPrefix + "agent-inject-secret-" + suffix
		templateAnnotation := vaultPrefix + "agent-inject-template-" + suffix
		fileAnnotation := vaultPrefix + "agent-inject-file-" + suffix
		permsAnnotation := vaultPrefix + "agent-inject-perms-" + suffix
		query, contents := annotations[secretAnnotation], annotations[templateAnnotation]
		if annotations[fileAnnotation] != file || annotations[permsAnnotation] != "0400" || !validBindingTemplate(query, version, contents) {
			break
		}
		for _, annotation := range []string{secretAnnotation, templateAnnotation, fileAnnotation, permsAnnotation} {
			usedAnnotations[annotation] = true
		}
		variables[name] = true
		expected[destination] = contents
		args = args[2:]
	}
	return nil, false
}

func noAdditionalTemplateAnnotations(annotations map[string]string, used map[string]bool) bool {
	for key := range annotations {
		if used[key] {
			continue
		}
		name, vault := strings.CutPrefix(key, vaultPrefix)
		if !vault {
			continue
		}
		for _, prefix := range []string{
			"agent-inject-secret", "agent-inject-template", "agent-inject-file", "agent-inject-perms",
			"agent-template-left-delim", "agent-template-right-delim", "error-on-missing-key",
		} {
			if strings.HasPrefix(name, prefix) {
				return false
			}
		}
	}
	return true
}

func validBindingTemplate(query, version, contents string) bool {
	dataPath, suffix, found := strings.Cut(query, "?version=")
	if !found || suffix != version || len(dataPath) > 2048 || !strings.Contains(dataPath, "/data/") {
		return false
	}
	for part := range strings.SplitSeq(dataPath, "/") {
		if !vaultLiteral.MatchString(part) {
			return false
		}
	}
	_, afterIndex, found := strings.Cut(contents, "index .Data.data ")
	if !found {
		return false
	}
	literal, _, _ := strings.Cut(afterIndex, " | toJSON ")
	key, err := strconv.Unquote(literal)
	return err == nil && vaultLiteral.MatchString(key) && contents == VaultBindingTemplate(query, key)
}

// stockAgentTemplates checks the config actually executed by Vault Agent.
// Injector can emit templates in a different order from the launcher args.
func stockAgentTemplates(encoded string, expected, annotations map[string]string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return false
	}
	canonical, err := jcs.Transform(raw)
	var config map[string]json.RawMessage
	if err != nil || json.Unmarshal(canonical, &config) != nil || string(config["exit_after_auth"]) != "true" ||
		string(config["pid_file"]) != `"/home/vault/.pid"` {
		return false
	}
	for key := range config {
		switch key {
		case "auto_auth", "exit_after_auth", "pid_file", "vault", "template", "template_config",
			"disable_idle_connections", "disable_keep_alives", "telemetry":
		default:
			return false
		}
	}
	if !stockAgentAccess(config["vault"], config["auto_auth"], annotations) {
		return false
	}
	var templates []map[string]string
	if rawTemplates, set := config["template"]; set && (json.Unmarshal(rawTemplates, &templates) != nil || templates == nil) {
		return false
	}
	if len(templates) != len(expected) {
		return false
	}
	seen := make(map[string]bool, len(templates))
	for _, template := range templates {
		destination := template["destination"]
		contents, found := expected[destination]
		if !found || seen[destination] || len(template) != 5 || template["contents"] != contents ||
			template["perms"] != "0400" || template["left_delimiter"] != "{{" || template["right_delimiter"] != "}}" {
			return false
		}
		seen[destination] = true
	}
	return true
}

func stockAgentAccess(rawVault, rawAuth json.RawMessage, annotations map[string]string) bool {
	var vault map[string]json.RawMessage
	var autoAuth, method map[string]json.RawMessage
	var authConfig map[string]string
	if json.Unmarshal(rawVault, &vault) != nil || json.Unmarshal(rawAuth, &autoAuth) != nil || len(autoAuth) != 2 ||
		string(autoAuth["sink"]) != `[{"config":{"path":"/home/vault/.vault-token"},"type":"file"}]` ||
		json.Unmarshal(autoAuth["method"], &method) != nil || len(method) != 3 || string(method["type"]) != `"kubernetes"` ||
		json.Unmarshal(method["config"], &authConfig) != nil || len(authConfig) != 2 {
		return false
	}
	var address, caCert, mount string
	if json.Unmarshal(vault["address"], &address) != nil || !validVaultService(address) || address != annotations[vaultPrefix+"service"] ||
		json.Unmarshal(method["mount_path"], &mount) != nil || !strings.HasPrefix(mount, "auth/") || mount != annotations[vaultPrefix+"auth-path"] ||
		!vaultLiteral.MatchString(authConfig["role"]) || authConfig["role"] != annotations[vaultPrefix+"role"] ||
		authConfig["token_path"] != authPath+"/token" {
		return false
	}
	for key, value := range vault {
		switch key {
		case "address":
		case "ca_cert":
			if json.Unmarshal(value, &caCert) != nil {
				return false
			}
		case "tls_skip_verify":
			if string(value) != "false" {
				return false
			}
		default:
			return false
		}
	}
	if annotations[vaultPrefix+"tls-secret"] == "" {
		return caCert == "" && annotations[vaultPrefix+"ca-cert"] == ""
	}
	file, inVolume := strings.CutPrefix(caCert, tlsPath+"/")
	return inVolume && vaultLiteral.MatchString(file) && caCert == annotations[vaultPrefix+"ca-cert"]
}

func validVaultService(value string) bool {
	origin, err := url.Parse(value)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawPath != "" || origin.ForceQuery || origin.RawQuery != "" ||
		origin.Fragment != "" || origin.String() != value {
		return false
	}
	if port := origin.Port(); port != "" {
		number, err := strconv.Atoi(port)
		return err == nil && number >= 1 && number <= 65535
	}
	return !strings.HasSuffix(origin.Host, ":")
}
