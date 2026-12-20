// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pagetoken"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// DatabaseEnrollmentCursor seals a scan position for the enrolled platform
// client. The cursor can cover candidates that the API elects not to disclose.
type DatabaseEnrollmentCursor struct {
	keys  *CursorKeys
	scope cursorScope
}

func (k *CursorKeys) NewDatabaseEnrollmentCursor(installation, peerURI, homeAccount, controller, target string) (*DatabaseEnrollmentCursor, error) {
	if k == nil || k.active == "" || k.keys[k.active] == nil {
		return nil, errors.New("database enrollment work requires the active cursor key")
	}
	return &DatabaseEnrollmentCursor{keys: k, scope: cursorScope{
		Subject: controller, Client: peerURI, ActorAccount: homeAccount, Method: "database-controller-work",
		Filter: installation + "/" + target, Order: "scope:asc",
	}}, nil
}

func (c *DatabaseEnrollmentCursor) Seal(address store.Address) (string, error) {
	if !validEnrollmentCursorAddress(address) {
		return "", invalidCursor()
	}
	return c.keys.seal(c.scope, pagetoken.Cursor{ID: strings.Join([]string{
		address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID,
	}, "/")}), nil
}

func (c *DatabaseEnrollmentCursor) Open(token string) (store.Address, error) {
	position, err := c.keys.open(token, c.scope)
	if err != nil || position == nil {
		return store.Address{}, err
	}
	pieces := strings.Split(position.ID, "/")
	if len(pieces) != 4 {
		return store.Address{}, invalidCursor()
	}
	address := store.Address{AccountID: pieces[0], ProjectID: pieces[1], ApplicationID: pieces[2], EnvironmentID: pieces[3]}
	if !validEnrollmentCursorAddress(address) {
		return store.Address{}, invalidCursor()
	}
	return address, nil
}

func validEnrollmentCursorAddress(address store.Address) bool {
	return ids.IsValid(address.AccountID, "acc") && ids.IsValid(address.ProjectID, "prj") &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID)
}
