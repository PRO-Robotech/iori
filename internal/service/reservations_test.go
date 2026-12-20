// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestReservationAndCatalogResourceNames(t *testing.T) {
	const id = "iap-0123456789abcdefg"
	empty := ""
	for _, omitted := range []*string{nil, &empty} {
		if got, err := reservationName(omitted, id, "/name"); err != nil || got != id {
			t.Fatalf("default name %q, err=%v", got, err)
		}
	}
	for _, name := range []string{"0", "a", "a--0", "1-" + strings.Repeat("z", 61)} {
		got, err := reservationName(&name, id, "/name")
		expr := `name="` + name + `"`
		page, filterErr := parseCatalogPage(10, &expr, nil)
		if err != nil || got != name || filterErr != nil || page.name != name {
			t.Errorf("name=%q: reserved=%q (%v), filtered=%q (%v)", name, got, err, page.name, filterErr)
		}
	}
	for _, name := range []string{"-a", "a-", "A", "a.b", "a_b", "a\n", "ю", strings.Repeat("a", 64)} {
		_, err := reservationName(&name, id, "/name")
		expr := `name="` + name + `"`
		_, filterErr := parseCatalogPage(10, &expr, nil)
		if status.Code(err) != codes.InvalidArgument || status.Code(filterErr) != codes.InvalidArgument {
			t.Errorf("invalid name %q: reservation=%v, filter=%v", name, err, filterErr)
		}
	}
	for _, expr := range []string{`name=""`, `name = "a"`, `name!="a"`} {
		if _, err := parseCatalogPage(10, &expr, nil); status.Code(err) != codes.InvalidArgument {
			t.Errorf("non-canonical filter %q: %v", expr, err)
		}
	}
}
