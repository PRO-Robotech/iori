// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCompletionScope(t *testing.T) {
	safe := regexp.MustCompile("^[a-z]+(-[a-z]+)*$")
	for _, attached := range []bool{true, false} {
		words := completionWords(attached)
		for verb, list := range words {
			seen := map[string]bool{}
			for _, name := range strings.Fields(list) {
				if !safe.MatchString(name) || seen[name] {
					t.Fatalf("unsafe or repeated word %q in %q", name, verb)
				}
				seen[name] = true
			}
			if verb != "" && (!safe.MatchString(verb) || !strings.Contains(" "+words[""]+" ", " "+verb+" ")) {
				t.Fatalf("unexpected completion topic %q", verb)
			}
		}
		all := " " + words[""] + " "
		for _, hidden := range []string{"kubelet-credential-provider", "vault-intent", "role", "policy", "federation", "organization"} {
			if strings.Contains(all, " "+hidden+" ") {
				t.Fatal(hidden)
			}
		}
		for _, local := range []string{"profile", "admin", "completion"} {
			if strings.Contains(all, " "+local+" ") == attached {
				t.Fatal(local)
			}
		}
		for _, inside := range []string{"put", "web", "workload", "exit"} {
			if strings.Contains(all, " "+inside+" ") != attached {
				t.Fatal(inside)
			}
		}
	}
}

func TestCompletionMatchesDocumentedCommands(t *testing.T) {
	commands := completionWords(false)
	for line := range strings.SplitSeq(usage, "\n") {
		command, ok := strings.CutPrefix(line, "  iori ")
		if !ok || strings.HasPrefix(command, "kubelet-") {
			continue
		}
		verb, tail, _ := strings.Cut(command, " ")
		if !strings.Contains(" "+commands[""]+" ", " "+verb+" ") {
			t.Errorf("command %s has no completion", verb)
		}
		if commands[verb] == "" {
			continue
		}
		name, _, _ := strings.Cut(tail, " ")
		name, _, _ = strings.Cut(name, "/")
		for _, choice := range strings.Split(name, "|") {
			if strings.HasPrefix(choice, "-") || strings.HasPrefix(choice, "[") {
				continue
			}
			if !strings.Contains(" "+commands[verb]+" ", " "+choice+" ") {
				t.Errorf("missing completion %s %s", verb, choice)
			}
		}
	}
}

func TestConsoleCompletion(t *testing.T) {
	for _, tc := range []struct{ input, suffix, choices string }{
		{"des", "cribe ", ""}, {"iori get dat", "abases ", ""}, {"get ap", "p", ""},
		{"get app", "", "app  apps"}, {"workload gr", "ant ", ""}, {"web c", "heck ", ""},
		{"web check --exp", "ect-marker ", ""}, {"iori web check --env ien-0123456789abcdefg --component app --ex", "pect-marker ", ""},
		{"web check --expect-marker ", "", ""}, {"web check --expect-marker private-value", "", ""},
		{"auth ", "", "login  status"}, {"auth rec", "", ""}, {"put name", "", ""},
		{"get project/hidden", "", ""}, {"member invite --email=hidden", "", ""},
		{"context use --ap", "p ", ""}, {"context use --app hidden", "", ""},
		{"app create --pla", "n ", ""}, {"image import --sou", "rce ", ""},
		{"cre", "ate ", ""}, {"create a", "pp ", ""}, {"help create e", "nv ", ""},
		{"create app --name api --pla", "n ", ""}, {"create env --ap", "p ", ""},
		{"create app --confirm-grant private", "", ""}, {"create env --app ", "", ""},
		{"even", "ts ", ""}, {"events --fo", "r ", ""}, {"get events --fo", "r ", ""},
		{"events --for env/staging --page-s", "ize ", ""}, {"events --page-token private", "", ""},
		{"events --prof", "", ""},
		{"image import --ex", "ample ", ""}, {"image import --example n", "otes ", ""},
		{"image import --example other", "", ""},
		{"image import --source hidden", "", ""},
		{"spec render n", "otes ", ""}, {"spec render notes env/test --data", "base-env ", ""},
		{"spec render notes env/test --stage m", "igration ", ""}, {"spec render notes env/test --stage ", "", "application  migration  order"},
		{"spec render notes env/test --im", "age ", ""}, {"spec render notes env/test --stage order --im", "age ", ""},
		{"spec render notes env/test --stage migration --database-env env/order --im", "age ", ""},
		{"spec render notes env/test --stage order --image private", "", ""},
		{"spec render notes env/test --database-env private", "", ""}, {"spec render notes private --stage m", "", ""},
		{"database mi", "gration ", ""}, {"database migration appr", "ove ", ""},
		{"database migration approve --dec", "ision-id ", ""}, {"database migration preview --targ", "", ""},
		{"copy en", "v ", ""},
		{"secret read --out-file ", "", ""}, {"--profile", "", ""}, {"auth login --", "", ""},
	} {
		suffix, choices := consoleCompletion(tc.input)
		if suffix != tc.suffix || choices != tc.choices {
			t.Errorf("%q => suffix %q choices %q", tc.input, suffix, choices)
		}
	}
}

func TestCompletionBash(t *testing.T) {
	var stdout, stderr bytes.Buffer
	root := t.TempDir()
	t.Setenv("HOME", root)
	if code := run(t.Context(), []string{"completion", "bash"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatal(code, stderr.String())
	}
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
		t.Fatal("completion touched the local profile")
	}
	var repeat bytes.Buffer
	if run(t.Context(), []string{"completion", "bash"}, &repeat, io.Discard) != 0 || repeat.String() != stdout.String() {
		t.Fatal("unstable completion script")
	}
	shell, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	script := stdout.String() + `
set -eu
complete -p iori >/dev/null
check() {
    local expected="$1"
    shift
    COMP_WORDS=(iori "$@")
    COMP_CWORD=$#
    COMPREPLY=(stale)
    _iori_complete
    [[ "${COMPREPLY[*]}" == "$expected" ]] || exit 13
}
check "get" ge
check "app apps" get ap
check "databases" get dat
check "register" auth reg
check "bash" completion b
check "attach" admin att
check "--app" context use --ap
check "--plan" app create --pla
check "create" cre
check "app" create a
check "env" help create e
check "--plan" create app --name api --pla
check "--app" create env --ap
check "" create app --confirm-grant private
check "" create env --app ''
check "events" even
check "--for" events --fo
check "--for" get events --fo
check "--page-size" events --for env/staging --page-s
check "" events --page-token private
check "--profile" events --prof
check "--source" image import --sou
check "--example" image import --ex
check "notes" image import --example n
check "" image import --example other
check "" image import --source hidden
check "notes" spec render n
check "--database-env" spec render notes env/test --data
check "migration" spec render notes env/test --stage m
check "--image" spec render notes env/test --im
check "--image" spec render notes env/test --stage order --im
check "--image" spec render notes env/test --stage migration --database-env env/order --im
check "" spec render notes env/test --stage order --image private
check "" spec render notes env/test --database-env private
check "migration" database mi
check "approve" database migration appr
check "--decision-id" database migration approve --dec
check "" database migration preview --targ
check "env" copy en
check "" context use --app hidden
check "console" admin attach co
check "recover" admin attach --port 17240 auth rec
check "verify-email" admin attach auth v
check "" get '$(touch unexpected)'
check "" '$(touch unexpected)' ''
check "" 'get' '*'
check "" member invite --email ''
check "" auth login --profile ''
check "" profile set name ''
check "" project grant ''
check "" workload
`
	cmd := exec.CommandContext(t.Context(), shell, "--noprofile", "--norc")
	cmd.Dir = root
	cmd.Env = []string{"HOME=" + root, "PATH=/usr/bin:/bin"}
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("Bash completion failed %v %q", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "unexpected")); !os.IsNotExist(err) {
		t.Fatal("completion evaluated input")
	}
}

func TestCompletionUsage(t *testing.T) {
	for _, line := range []string{"completion --help", "help completion", "completion bash -h"} {
		var out bytes.Buffer
		if run(t.Context(), strings.Fields(line), &out, io.Discard) != 0 || !strings.Contains(out.String(), "source <(iori completion bash)") {
			t.Fatal(line, out.String())
		}
	}
	for _, args := range [][]string{{"completion"}, {"completion", "private"}, {"completion", "bash", "private"}, {"completion", "private", "--help"}} {
		var out, diagnostic bytes.Buffer
		if run(t.Context(), args, &out, &diagnostic) != 2 || out.Len() != 0 || strings.Contains(diagnostic.String(), "private") {
			t.Fatal("unsafe completion error")
		}
	}
}
