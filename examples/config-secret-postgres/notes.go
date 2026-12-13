// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxNoteBytes = 2000
	databaseIO   = 2 * time.Second
)

type notesApp struct {
	db         *pgxpool.Pool
	marker     string
	writeToken [sha256.Size]byte
}

type note struct {
	ID        string    `json:"id"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"createdAt"`
}

func (app notesApp) routes() http.Handler {
	routes := http.NewServeMux()
	routes.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	routes.HandleFunc("GET /readyz", app.ready)
	routes.HandleFunc("GET /notes", app.list)
	routes.HandleFunc("GET /notes/{id}", app.get)
	routes.HandleFunc("POST /notes", app.create)
	return routes
}

func (app notesApp) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), databaseIO)
	defer cancel()
	var ready bool
	err := app.db.QueryRow(ctx, `
		SELECT NOT pg_catalog.pg_is_in_recovery()
		   AND pg_catalog.current_setting('transaction_read_only') = 'off'
		   AND pg_catalog.has_schema_privilege('iori_example', 'USAGE')
		   AND pg_catalog.has_table_privilege(pg_catalog.to_regclass('iori_example.notes'), 'SELECT')
		   AND pg_catalog.has_table_privilege(pg_catalog.to_regclass('iori_example.notes'), 'INSERT')
	`).Scan(&ready)
	if err != nil || !ready {
		respond(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready"})
		return
	}
	respond(w, http.StatusOK, map[string]string{"status": "ready", "marker": app.marker})
}

func (app notesApp) list(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), databaseIO)
	defer cancel()
	rows, err := app.db.Query(ctx, `
		SELECT id, body, created_at FROM iori_example.notes
		ORDER BY created_at DESC, id DESC LIMIT 50
	`)
	if err != nil {
		databaseFailure(w)
		return
	}
	defer rows.Close()
	notes := make([]note, 0)
	for rows.Next() {
		var item note
		if err := rows.Scan(&item.ID, &item.Text, &item.CreatedAt); err != nil {
			databaseFailure(w)
			return
		}
		item.CreatedAt = item.CreatedAt.UTC()
		notes = append(notes, item)
	}
	if rows.Err() != nil {
		databaseFailure(w)
		return
	}
	respond(w, http.StatusOK, struct {
		Marker string `json:"marker"`
		Notes  []note `json:"notes"`
	}{app.marker, notes})
}

func (app notesApp) get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if len(id) < 26 || len(id) > 80 || strings.ContainsFunc(id, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '2' && r <= '7')
	}) {
		respond(w, http.StatusNotFound, map[string]string{"error": "note not found"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), databaseIO)
	defer cancel()
	item := note{ID: id}
	err := app.db.QueryRow(ctx, `SELECT body, created_at FROM iori_example.notes WHERE id = $1`, id).Scan(&item.Text, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		respond(w, http.StatusNotFound, map[string]string{"error": "note not found"})
		return
	}
	if err != nil {
		databaseFailure(w)
		return
	}
	item.CreatedAt = item.CreatedAt.UTC()
	respond(w, http.StatusOK, struct {
		Marker string `json:"marker"`
		Note   note   `json:"note"`
	}{app.marker, item})
}

func (app notesApp) create(w http.ResponseWriter, r *http.Request) {
	if !app.mayWrite(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		respond(w, http.StatusUnauthorized, map[string]string{"error": "write token required"})
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		respond(w, http.StatusUnsupportedMediaType, map[string]string{"error": "expected application/json"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	var overflow *http.MaxBytesError
	if errors.As(err, &overflow) {
		respond(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request too large"})
		return
	}
	text, valid := noteText(body)
	if err != nil || !valid {
		respond(w, http.StatusBadRequest, map[string]string{"error": "provide a nonempty text field of at most 2000 UTF-8 bytes"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), databaseIO)
	defer cancel()
	item := note{ID: rand.Text(), Text: text}
	err = app.db.QueryRow(ctx, `INSERT INTO iori_example.notes (id, body) VALUES ($1, $2) RETURNING created_at`, item.ID, item.Text).Scan(&item.CreatedAt)
	if err != nil {
		databaseFailure(w)
		return
	}
	item.CreatedAt = item.CreatedAt.UTC()
	w.Header().Set("Location", "/notes/"+item.ID)
	respond(w, http.StatusCreated, item)
}

func (app notesApp) mayWrite(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(token) > 256 {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(digest[:], app.writeToken[:]) == 1
}

func noteText(body []byte) (string, bool) {
	if !utf8.Valid(body) {
		return "", false
	}
	var request struct {
		Text string `json:"text"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return "", false
	}
	return request.Text, len(request.Text) <= maxNoteBytes && strings.TrimSpace(request.Text) != "" && !strings.ContainsRune(request.Text, 0)
}

func databaseFailure(w http.ResponseWriter) {
	respond(w, http.StatusServiceUnavailable, map[string]string{"error": "database unavailable"})
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
