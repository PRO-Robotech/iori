// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"slices"
	"testing"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestResolveOCIArgv(t *testing.T) {
	blob := []byte(`{"os":"linux","architecture":"amd64","config":{"Entrypoint":["app","entry part"],"Cmd":["$(KNOWN)","$$",""]}}`)
	values := func(args ...string) *ioriv1.StringValues { return &ioriv1.StringValues{Values: args} }
	for _, tc := range []struct {
		name          string
		command, args *ioriv1.StringValues
		want          []string
	}{
		{"image argv", nil, nil, []string{"app", "entry part", "$(KNOWN)", "$$", ""}},
		{"omit image Cmd", nil, values(), []string{"app", "entry part"}},
		{"replace command only", values("./new", "a b"), nil, []string{"./new", "a b", "$(KNOWN)", "$$", ""}},
		{"replace args only", nil, values("--", "", "a\nb"), []string{"app", "entry part", "--", "", "a\nb"}},
		{"replace both parts", values("./literal"), values("${PATH}"), []string{"./literal", "${PATH}"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argv, err := ResolveOCIArgv(blob, ociDigest(blob), tc.command, tc.args)
			if err != nil || !slices.Equal(argv, tc.want) {
				t.Fatalf("resolved argv %q, want %q: %v", argv, tc.want, err)
			}
		})
	}

	changed := []byte(`{"config":{"Cmd":["./changed"]}}`)
	if argv, err := ResolveOCIArgv(changed, ociDigest(blob), nil, nil); argv != nil || !errors.Is(err, ErrInvalidLaunch) {
		t.Fatalf("accepted different config blob: %q (%v)", argv, err)
	}
	if argv, err := ResolveOCIArgv(blob, ociDigest(blob), values(), nil); argv != nil || !errors.Is(err, ErrInvalidLaunch) {
		t.Fatalf("accepted explicitly empty command: %q (%v)", argv, err)
	}
	malformed := []byte(`{"config":{"Entrypoint":["app"],"Cmd":[null]}}`)
	if argv, err := ResolveOCIArgv(malformed, ociDigest(malformed), nil, values()); argv != nil || !errors.Is(err, ErrInvalidLaunch) {
		t.Fatalf("explicit override hid malformed config: %q (%v)", argv, err)
	}
}

func TestResolveOCIArgvPreservesUnicode(t *testing.T) {
	for _, malformed := range []string{`\ud800`, `\udfff`} {
		blob := []byte(`{"config":{"Entrypoint":["app"],"Cmd":["` + malformed + `"]}}`)
		if argv, err := ResolveOCIArgv(blob, ociDigest(blob), nil, nil); argv != nil || !errors.Is(err, ErrInvalidLaunch) {
			t.Fatalf("accepted lone surrogate %q: %q (%v)", malformed, argv, err)
		}
	}
	blob := []byte(`{"config":{"Entrypoint":["app"],"Cmd":["\ufffd","\ud83d\udca1"]}}`)
	argv, err := ResolveOCIArgv(blob, ociDigest(blob), nil, nil)
	if err != nil || !slices.Equal(argv, []string{"app", "\uFFFD", "\U0001F4A1"}) {
		t.Fatalf("valid Unicode changed: %q (%v)", argv, err)
	}
}
