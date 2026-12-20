// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

var adminWebNoteID = regexp.MustCompile(`^[A-Z2-7]{26,80}$`)
var adminWebNoteToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

type adminWebNote struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

func checkAdminWebNotes(ctx context.Context, transport *http.Transport, endpoint url.URL, name string) (string, error) {
	token, err := readAdminWebNoteToken(adminTunnelWorkspace(ctx), name)
	if err != nil {
		return "", err
	}
	defer clear(token)
	text := "Iori web check " + rand.Text()
	body, err := json.Marshal(struct {
		Text string `json:"text"`
	}{Text: text})
	if err != nil {
		return "", errors.New("Could not prepare the example note.")
	}

	endpoint.Path = "/notes"
	status, raw, err := adminWebRequest(ctx, transport, http.MethodPost, endpoint, bytes.NewReader(body), string(token), true)
	if err != nil {
		return "", fmt.Errorf("Could not confirm note creation. The application may have stored a note. %w", err)
	}
	var created adminWebNote
	if status != http.StatusCreated || json.Unmarshal(raw, &created) != nil || !adminWebNoteID.MatchString(created.ID) || created.Text != text {
		return "", errors.New("The application did not confirm creation of the example note. It may have stored a note.")
	}

	endpoint.Path += "/" + created.ID
	status, raw, err = adminWebRequest(ctx, transport, http.MethodGet, endpoint, nil, "", true)
	if err != nil {
		return "", fmt.Errorf("The example note was created but reading it failed. %w", err)
	}
	var response struct {
		Note adminWebNote `json:"note"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &response) != nil || response.Note != created {
		return "", errors.New("The example note was created but the read did not return the same ID and text.")
	}
	return created.ID, nil
}

func readAdminWebNoteToken(workspace, name string) ([]byte, error) {
	invalid := errors.New("Use put NAME to provide one application write token in a private file in this console session.")
	if workspace == "" || name == "iori" || !profileName.MatchString(name) {
		return nil, invalid
	}
	const limit = 256
	raw, err := trustedfile.Read(filepath.Join(workspace, name), limit+2, true)
	if err != nil {
		return nil, invalid
	}
	token := bytes.TrimSuffix(raw, []byte("\n"))
	if len(token) < len(raw) {
		token = bytes.TrimSuffix(token, []byte("\r"))
	}
	if len(token) > limit || !adminWebNoteToken.Match(token) {
		clear(raw)
		return nil, invalid
	}
	return token, nil
}
