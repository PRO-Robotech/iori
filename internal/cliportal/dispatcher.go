// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"errors"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

// NewEmbeddedHandler enables portal reads when the API installs its local dispatcher.
func NewEmbeddedHandler(origin string, sessions *SessionStore, kaname Backend) (*Handler, error) {
	handler, err := NewLoginHandler(origin, sessions, kaname)
	if err != nil {
		return nil, err
	}
	if _, ok := sessions.apiOrigins[origin]; !ok {
		return nil, errors.New("embedded portal requires its exact origin as an Iori API origin")
	}
	handler.embeddedReads = true
	return handler, nil
}

// WithLocalReads binds embedded portal reads to the public API before mounting.
func (c *PublicLogin) WithLocalReads(bind func(origin string) (http.RoundTripper, error)) (*PublicLogin, error) {
	if c == nil || c.primary == nil {
		return nil, errors.New("public CLI login requires a primary handler")
	}
	if !c.primary.embeddedReads {
		if c.primary.revisions != nil {
			return nil, errors.New("API-embedded portal requires a local read handler")
		}
		return c, nil
	}
	if bind == nil {
		return nil, errors.New("API-embedded portal requires a local dispatcher")
	}
	dispatcher, err := bind(c.primary.origin)
	if err != nil {
		return nil, err
	}
	client, err := ioriclient.NewLocalReader(c.primary.origin, revisionRecipient, dispatcher)
	if err != nil {
		return nil, err
	}
	primary := *c.primary
	primary.revisions = client
	login := *c
	login.primary = &primary
	return &login, nil
}
