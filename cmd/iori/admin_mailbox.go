// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	adminTestMailboxOrigin       = "https://kaname-mailbox.prt-kaname.svc.cluster.local"
	adminTestMailboxCAFile       = "/etc/iori-admin-mailbox/kaname-server.ca.crt"
	adminTestMailboxKanameOrigin = "https://kaname.prt-kaname.svc.cluster.local:9096"
	adminTestMailboxDomain       = "kaname-helm.test"
	adminTestMailboxSender       = "kaname@" + adminTestMailboxDomain
	adminTestMailboxReplyLimit   = 32 << 10
	adminTestMailboxSearchLimit  = 5
	adminTestMailboxWait         = 80 * time.Second
	adminTestMailboxPoll         = 2 * time.Second
)

var (
	adminTestMailboxAddress = regexp.MustCompile(`^iori-[0-9a-f]{32}@kaname-helm\.test$`)
	// Mailpit v1.35.1 uses 22-character alphanumeric database IDs.
	adminTestMailboxMessageID = regexp.MustCompile(`^[A-Za-z0-9]{22}$`)
	// Kaname renders ten Crockford base32 characters in two groups of five.
	adminTestMailboxCode     = regexp.MustCompile(`(?m)^Код подтверждения:\r?\n\r?\n[ \t]*([0-9ABCDEFGHJKMNPQRSTVWXYZ]{5}-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{5})\r?$`)
	errAdminTestMailboxReply = errors.New("the test mailbox returned an invalid response")
	errAdminTestMailboxWait  = errors.New("the verification email did not arrive in time")
)

type adminTestMailbox struct {
	address string
	origin  string
	http    *http.Client
}

type adminTestMailboxMessage struct {
	ID   string
	From struct{ Address string }
	To   []struct{ Address string }
	Cc   []struct{ Address string }
	Bcc  []struct{ Address string }
}

func (m adminTestMailboxMessage) matches(address string) bool {
	return m.From.Address == adminTestMailboxSender && len(m.To) == 1 && m.To[0].Address == address &&
		len(m.Cc) == 0 && len(m.Bcc) == 0
}

func runAdminTestMailboxRegister(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	if os.Getenv("IORI_ADMIN_MAILBOX_ORIGIN") != adminTestMailboxOrigin ||
		os.Getenv("IORI_ADMIN_MAILBOX_CA_FILE") != adminTestMailboxCAFile ||
		os.Getenv("IORI_ADMIN_KANAME_ORIGIN") != adminTestMailboxKanameOrigin {
		fmt.Fprintln(stderr, "Test mailbox registration is available only on the configured Kind stand.")
		return 2
	}
	ca, err := readAdminTestMailboxCA(adminTestMailboxCAFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	mailbox, err := newAdminTestMailbox(adminTestMailboxOrigin, ca)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer mailbox.http.CloseIdleConnections()
	kaname, err := newAdminRegistrationClient(adminTestMailboxKanameOrigin, os.Getenv("IORI_ADMIN_CA_FILE"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer kaname.http.CloseIdleConnections()
	return runAdminRegistration(ctx, kaname, "", mailbox, stdin, stdout, stderr)
}

func newAdminTestMailboxAddress() string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return "iori-" + hex.EncodeToString(nonce[:]) + "@" + adminTestMailboxDomain
}

func readAdminTestMailboxCA(path string) ([]byte, error) {
	errCA := errors.New("cannot read the Kind test mailbox CA")
	// The fixed read-only ConfigMap mount publishes its file through a symlink.
	file, err := os.Open(path)
	if err != nil {
		return nil, errCA
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCertFileSize {
		return nil, errCA
	}
	ca, err := io.ReadAll(io.LimitReader(file, maxCertFileSize+1))
	if err != nil || len(ca) > maxCertFileSize {
		return nil, errCA
	}
	return ca, nil
}

func newAdminTestMailbox(origin string, ca []byte) (*adminTestMailbox, error) {
	origin, err := ioriclient.NormalizeOrigin(origin)
	if err != nil {
		return nil, errors.New("invalid Kind test mailbox HTTPS origin")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("the Kind test mailbox CA is invalid")
	}
	return &adminTestMailbox{address: newAdminTestMailboxAddress(), origin: origin, http: &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			MaxResponseHeaderBytes: adminTestMailboxReplyLimit,
			DisableCompression:     true,
		},
		Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

func (m *adminTestMailbox) verificationCode(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, adminTestMailboxWait)
	defer cancel()
	poll := time.NewTicker(adminTestMailboxPoll)
	defer poll.Stop()
	for {
		code, err := m.findCode(ctx)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			clear(code)
			return nil, errAdminTestMailboxWait
		}
		if err != nil || code != nil {
			return code, err
		}
		select {
		case <-ctx.Done():
			return nil, errAdminTestMailboxWait
		case <-poll.C:
		}
	}
}

func (m *adminTestMailbox) findCode(ctx context.Context) ([]byte, error) {
	if !adminTestMailboxAddress.MatchString(m.address) {
		return nil, errors.New("invalid address for the Kind test mailbox")
	}
	query := url.Values{
		"query": {`to:"` + m.address + `"`},
		"limit": {strconv.Itoa(adminTestMailboxSearchLimit)},
	}
	var search struct {
		Messages []adminTestMailboxMessage `json:"messages"`
		Count    *int                      `json:"messages_count"`
	}
	if err := m.get(ctx, "/api/v1/search?"+query.Encode(), &search); err != nil {
		return nil, err
	}
	if search.Count == nil || *search.Count != len(search.Messages) || len(search.Messages) > adminTestMailboxSearchLimit {
		return nil, errAdminTestMailboxReply
	}
	// Mailpit search can match a substring or display name. Check the exact
	// sender and recipient in the search metadata before requesting any body.
	id := ""
	for _, message := range search.Messages {
		if !message.matches(m.address) {
			continue
		}
		if id != "" || !adminTestMailboxMessageID.MatchString(message.ID) {
			return nil, errAdminTestMailboxReply
		}
		id = message.ID
	}
	if id == "" {
		return nil, nil
	}
	var message struct {
		adminTestMailboxMessage
		Text string
	}
	if err := m.get(ctx, "/api/v1/message/"+id, &message); err != nil {
		return nil, err
	}
	if message.ID != id || !message.matches(m.address) {
		return nil, errAdminTestMailboxReply
	}
	matches := adminTestMailboxCode.FindAllStringSubmatch(message.Text, 2)
	if len(matches) != 1 {
		return nil, errAdminTestMailboxReply
	}
	return []byte(matches[0][1]), nil
}

func (m *adminTestMailbox) get(ctx context.Context, path string, reply any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, m.origin+path, nil)
	if err != nil {
		return errAdminTestMailboxReply
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := m.http.Do(request)
	if err != nil {
		return errors.New("could not connect to the Kind test mailbox over HTTPS")
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" {
		return errAdminTestMailboxReply
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, adminTestMailboxReplyLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > adminTestMailboxReplyLimit || json.Unmarshal(raw, reply) != nil {
		return errAdminTestMailboxReply
	}
	return nil
}
