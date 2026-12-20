// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

var adminWebNoteID = regexp.MustCompile(`^[A-Z2-7]{26,80}$`)
var adminWebNoteReference = regexp.MustCompile(`^[A-Z2-7]{26,80}@sha256:[0-9a-f]{64}$`)
var adminWebNoteToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

type adminWebNote struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// A reference covers the exact original ID and random challenge. No payload,
// credential or URL from a previous session is passed to the next route.
func (note adminWebNote) reference() string {
	return fmt.Sprintf("%s@sha256:%x", note.ID, sha256.Sum256([]byte(note.ID+"\x00"+note.Text)))
}

func checkAdminWebNotes(ctx context.Context, transport *http.Transport, endpoint url.URL, name, reference string) (adminWebNote, error) {
	var zero adminWebNote
	if reference != "" {
		if name != "" || !adminWebNoteReference.MatchString(reference) {
			return zero, errors.New("Use the noteRef from a previous successful write without a token file.")
		}
	} else {
		created, err := createAdminWebNote(ctx, transport, endpoint, name)
		if err != nil {
			return zero, err
		}
		reference = created.reference()
	}
	id, _, _ := strings.Cut(reference, "@")
	endpoint.Path = "/notes/" + id
	status, raw, err := adminWebRequest(ctx, transport, http.MethodGet, endpoint, nil, "", true)
	if err != nil {
		if name != "" {
			return zero, fmt.Errorf("The example note was created but reading it failed. %w", err)
		}
		return zero, fmt.Errorf("Could not read the saved note. %w", err)
	}
	var response struct {
		Note adminWebNote `json:"note"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &response) != nil || response.Note.ID != id || response.Note.reference() != reference {
		return zero, errors.New("The note does not match the saved ID and content. Check the environment and database binding.")
	}
	return response.Note, nil
}

func createAdminWebNote(ctx context.Context, transport *http.Transport, endpoint url.URL, name string) (adminWebNote, error) {
	token, err := readAdminWebNoteToken(adminTunnelWorkspace(ctx), name)
	if err != nil {
		return adminWebNote{}, err
	}
	defer clear(token)
	text := "Iori web check " + rand.Text()
	body, err := json.Marshal(struct {
		Text string `json:"text"`
	}{Text: text})
	if err != nil {
		return adminWebNote{}, errors.New("Could not prepare the example note.")
	}

	endpoint.Path = "/notes"
	status, raw, err := adminWebRequest(ctx, transport, http.MethodPost, endpoint, bytes.NewReader(body), string(token), true)
	if err != nil {
		return adminWebNote{}, fmt.Errorf("Could not confirm note creation. The application may have stored a note. %w", err)
	}
	var created adminWebNote
	if status != http.StatusCreated || json.Unmarshal(raw, &created) != nil || !adminWebNoteID.MatchString(created.ID) || created.Text != text {
		return adminWebNote{}, errors.New("The application did not confirm creation of the example note. It may have stored a note.")
	}
	return created, nil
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
