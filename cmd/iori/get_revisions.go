// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	revisionHistoryPageSize = 100
	revisionHistoryMaxPages = 100
	revisionHistoryTimeout  = time.Minute
)

type revisionCatalogEntry struct {
	Revision      int64  `json:"revision,string"`
	EnvironmentID string `json:"environmentId"`
	CreatedAt     string `json:"createdAt"`
	SpecDigest    string `json:"specDigest"`
}

func revisionEntry(env string, revision int64, created *timestamppb.Timestamp, digest string) revisionCatalogEntry {
	// The history API scopes its responses by the environment in the
	// request path. Neither the summary nor the snapshot carries an ID.
	return revisionCatalogEntry{
		Revision: revision, EnvironmentID: env, CreatedAt: catalogCreated(created), SpecDigest: digest,
	}
}

func runGetRevisions(ctx context.Context, client *ioriclient.Client, cmd command, exact *int64, stdout, stderr io.Writer) int {
	var entries []revisionCatalogEntry
	var meta ioriclient.ResponseMeta
	var err error
	if exact != nil {
		snapshot, response, readErr := client.GetSpecRevision(ctx, cmd.envID, *exact)
		meta, err = response, readErr
		if err == nil {
			entries = []revisionCatalogEntry{
				revisionEntry(cmd.envID, snapshot.GetRevision(), snapshot.GetCreatedAt(), snapshot.GetSpecDigest()),
			}
		}
	} else {
		entries, meta, err = readRevisionHistory(ctx, client, cmd.envID)
	}
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	if err := writeRevisionCatalog(stdout, cmd.output, exact != nil, entries); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}

func readRevisionHistory(ctx context.Context, client *ioriclient.Client, env string) ([]revisionCatalogEntry, ioriclient.ResponseMeta, error) {
	ctx, cancel := context.WithTimeout(ctx, revisionHistoryTimeout)
	defer cancel()
	entries := make([]revisionCatalogEntry, 0)
	usedCursors := make(map[string]bool)
	cursor := ""
	for range revisionHistoryMaxPages {
		page, meta, err := client.ListSpecRevisions(ctx, env, revisionHistoryPageSize, cursor)
		if err != nil {
			return nil, meta, err
		}
		rows, next := page.GetSpecRevisions(), page.GetNextPageToken()
		if len(rows) == 0 && (cursor != "" || next != "") {
			return nil, meta, errors.New("invalid empty page in Iori revision history")
		}
		if len(entries) > 0 && rows[0].GetRevision() >= entries[len(entries)-1].Revision {
			return nil, meta, errors.New("Iori revision history is out of order across pages")
		}
		for _, row := range rows {
			entries = append(entries, revisionEntry(env, row.GetRevision(), row.GetCreatedAt(), row.GetSpecDigest()))
		}
		if next == "" {
			return entries, meta, nil
		}
		if usedCursors[next] || entries[len(entries)-1].Revision == 1 {
			return nil, meta, errors.New("invalid continuation in Iori revision history")
		}
		usedCursors[next] = true
		cursor = next
	}
	return nil, ioriclient.ResponseMeta{}, errors.New("Iori revision history exceeds 100 pages. Use iori spec history to read it in pages")
}

func writeRevisionCatalog(out io.Writer, format string, exact bool, entries []revisionCatalogEntry) error {
	switch format {
	case "json":
		if exact {
			return json.NewEncoder(out).Encode(entries[0])
		}
		return json.NewEncoder(out).Encode(struct {
			Revisions []revisionCatalogEntry `json:"revisions"`
		}{Revisions: entries})
	case "name":
		for _, entry := range entries {
			if _, err := fmt.Fprintf(out, "revision/%d\n", entry.Revision); err != nil {
				return err
			}
		}
		return nil
	}
	table := resourceTable{kind: "revision", header: []string{"REVISION", "CREATED"}}
	if format == "wide" {
		table.header = append(table.header, "SPEC DIGEST", "ENV ID")
	}
	for _, entry := range entries {
		row := []string{strconv.FormatInt(entry.Revision, 10), entry.CreatedAt}
		if format == "wide" {
			row = append(row, entry.SpecDigest, entry.EnvironmentID)
		}
		table.add(row...)
	}
	return table.write(out, format)
}
