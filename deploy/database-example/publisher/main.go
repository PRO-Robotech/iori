// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// The independent publisher verifies a CloudNativePG runtime login and
// publishes its connection string and public CA to one immutable KV v2 slot.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	user               = "iori_example_app"
	database           = "application"
	probeCA            = "/run/postgres-ca/ca.crt"
	maxResponseBytes   = 256 << 10
	maxTrustBytes      = 64 << 10
	maxCredentialBytes = 16 << 10
)

var (
	pathPart     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	postgresHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*-rw\.[a-z0-9][a-z0-9-]*\.svc$`)
)

type settings struct {
	host, origin, namespace     string
	authMount, role, mount, key string
}

func main() {
	if err := run(); err != nil {
		// Raw driver and OpenBao errors may contain connection metadata.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := readSettings()
	if err != nil {
		return err
	}
	username, err := readFile("/run/postgres-credential/username", maxCredentialBytes)
	if err != nil || username != user {
		return errors.New("unexpected database runtime username")
	}
	password, err := readFile("/run/postgres-credential/password", maxCredentialBytes)
	if err != nil || password == "" || strings.TrimSpace(password) != password || strings.ContainsRune(password, 0) {
		return errors.New("database runtime password unavailable")
	}
	ca, roots, err := postgresTrust()
	if err != nil {
		return err
	}
	dsn := cfg.dsn(password)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := waitForDatabase(ctx, dsn, roots); err != nil {
		return err
	}

	origin, err := openBaoClient(cfg)
	if err != nil {
		return err
	}
	jwt, err := readFile("/run/bao-token/token", maxCredentialBytes)
	if err != nil || strings.TrimSpace(jwt) == "" {
		return errors.New("OpenBao projected credential unavailable")
	}
	if err := origin.login(ctx, strings.TrimSpace(jwt), cfg.authMount, cfg.role); err != nil {
		return err
	}
	if err := origin.publish(ctx, cfg.mount+"/data/"+cfg.key, dsn, ca); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Mount   string   `json:"mount"`
		Path    string   `json:"path"`
		Version string   `json:"version"`
		Keys    []string `json:"keys"`
	}{cfg.mount, cfg.key, "1", []string{"dsn", "ca"}})
}

func readSettings() (settings, error) {
	cfg := settings{
		host:   os.Getenv("PUBLISH_PG_HOST"),
		origin: os.Getenv("PUBLISH_BAO_ORIGIN"), namespace: os.Getenv("PUBLISH_BAO_NAMESPACE"),
		authMount: os.Getenv("PUBLISH_BAO_AUTH_MOUNT"), role: os.Getenv("PUBLISH_BAO_ROLE"),
		mount: os.Getenv("PUBLISH_BAO_KV_MOUNT"), key: os.Getenv("PUBLISH_BAO_KEY"),
	}
	endpoint, err := url.Parse(cfg.origin)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || strings.Contains(cfg.origin, "#") ||
		!postgresHost.MatchString(cfg.host) ||
		!pathPart.MatchString(cfg.role) || !validPath(cfg.authMount) || !validPath(cfg.mount) || !validPath(cfg.key) ||
		(cfg.namespace != "" && !validPath(cfg.namespace)) {
		return settings{}, errors.New("invalid database publisher installation configuration")
	}
	return cfg, nil
}

func validPath(value string) bool {
	if len(value) > 1024 {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if !pathPart.MatchString(component) {
			return false
		}
	}
	return true
}

func (s settings) dsn(password string) string {
	endpoint := url.URL{
		Scheme: "postgresql", Host: net.JoinHostPort(s.host, "5432"), Path: "/" + database,
		User:     url.UserPassword(user, password),
		RawQuery: url.Values{"sslmode": {"verify-full"}, "connect_timeout": {"5"}}.Encode(),
	}
	return endpoint.String()
}

func postgresTrust() (string, *x509.CertPool, error) {
	file, err := readFile(probeCA, maxTrustBytes)
	if err != nil {
		return "", nil, errors.New("PostgreSQL server trust unavailable")
	}
	roots := x509.NewCertPool()
	var publicPEM bytes.Buffer
	for remaining := bytes.TrimSpace([]byte(file)); len(remaining) != 0; {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return "", nil, errors.New("PostgreSQL server trust must contain only public CA certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return "", nil, errors.New("invalid PostgreSQL CA certificate")
		}
		roots.AddCert(cert)
		publicPEM.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		remaining = bytes.TrimSpace(rest)
	}
	if publicPEM.Len() == 0 {
		return "", nil, errors.New("PostgreSQL server trust must contain a CA certificate")
	}
	return publicPEM.String(), roots, nil
}

func waitForDatabase(ctx context.Context, dsn string, roots *x509.CertPool) error {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify ||
		cfg.TLSConfig.ServerName != cfg.Host || len(cfg.Fallbacks) != 0 {
		return errors.New("invalid PostgreSQL runtime connection parameters")
	}
	cfg.TLSConfig.RootCAs = roots
	cfg.TLSConfig.MinVersion = tls.VersionTLS12
	for ctx.Err() == nil {
		probe, cancel := context.WithTimeout(ctx, 7*time.Second)
		ready := verifyDatabase(probe, cfg)
		cancel()
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	return errors.New("runtime login did not confirm the verified primary and expected PostgreSQL privileges")
}

func verifyDatabase(ctx context.Context, cfg *pgx.ConnConfig) bool {
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return false
	}
	defer conn.Close(ctx)
	var db, role string
	var expectedPrivileges bool
	err = conn.QueryRow(ctx, `
		SELECT current_database(), current_user,
		       NOT pg_is_in_recovery()
		       AND NOT r.rolsuper AND NOT r.rolcreaterole AND NOT r.rolcreatedb
		       AND d.datdba <> r.oid
		       AND has_schema_privilege(current_user, 'iori_example', 'USAGE')
		       AND NOT has_schema_privilege(current_user, 'iori_example', 'CREATE')
		       AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
		       AND NOT has_database_privilege(current_user, current_database(), 'CREATE')
		       AND NOT has_database_privilege(current_user, current_database(), 'TEMPORARY')
		  FROM pg_catalog.pg_roles r, pg_catalog.pg_database d
		 WHERE r.rolname = current_user AND d.datname = current_database()`).Scan(&db, &role, &expectedPrivileges)
	return err == nil && db == database && role == user && expectedPrivileges
}

type bao struct {
	client            *http.Client
	origin, namespace string
	token             string
}

func openBaoClient(cfg settings) (*bao, error) {
	ca, err := readFile("/run/bao-ca/ca.crt", maxTrustBytes)
	if err != nil {
		return nil, errors.New("OpenBao server trust unavailable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		return nil, errors.New("invalid OpenBao server trust")
	}
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, MinVersion: tls.VersionTLS12,
		}},
		// The installed OpenBao origin must route to the active node.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &bao{client: client, origin: cfg.origin, namespace: cfg.namespace}, nil
}

func (b *bao) login(ctx context.Context, jwt, mount, role string) error {
	var response struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	code, err := b.request(ctx, http.MethodPost, "auth/"+mount+"/login", map[string]string{"jwt": jwt, "role": role}, &response)
	if err != nil || code != http.StatusOK || response.Auth.ClientToken == "" {
		return errors.New("OpenBao rejected the dedicated Kubernetes publisher identity")
	}
	b.token = response.Auth.ClientToken
	return nil
}

func (b *bao) publish(ctx context.Context, key, dsn, ca string) error {
	readExact := func() (bool, int, error) {
		var existing struct {
			Data struct {
				Data     map[string]string `json:"data"`
				Metadata struct {
					Version int `json:"version"`
				} `json:"metadata"`
			} `json:"data"`
		}
		code, err := b.request(ctx, http.MethodGet, key, nil, &existing)
		if err != nil || code != http.StatusOK || existing.Data.Metadata.Version != 1 || len(existing.Data.Data) != 2 {
			return false, code, err
		}
		dsnMatch := subtle.ConstantTimeCompare([]byte(existing.Data.Data["dsn"]), []byte(dsn))
		caMatch := subtle.ConstantTimeCompare([]byte(existing.Data.Data["ca"]), []byte(ca))
		return dsnMatch&caMatch == 1, code, nil
	}
	matches, code, err := readExact()
	if err != nil {
		return errors.New("could not read the exact OpenBao publication slot")
	}
	if matches {
		return nil
	}
	if code != http.StatusNotFound {
		return errors.New("OpenBao publication slot is occupied or unavailable")
	}
	// CAS zero prevents overwriting an existing version, even under concurrent
	// execution. An uncertain write succeeds only after an exact read-back.
	payload := struct {
		Options struct {
			CAS int `json:"cas"`
		} `json:"options"`
		Data map[string]string `json:"data"`
	}{Data: map[string]string{"dsn": dsn, "ca": ca}}
	_, _ = b.request(ctx, http.MethodPost, key, payload, nil)
	matches, _, err = readExact()
	if err != nil || !matches {
		return errors.New("could not confirm immutable credential version 1 in OpenBao")
	}
	return nil
}

func (b *bao) request(ctx context.Context, method, endpoint string, input, output any) (int, error) {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, b.origin+"/v1/"+endpoint, body)
	if err != nil {
		return 0, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if b.namespace != "" {
		request.Header.Set("X-Vault-Namespace", b.namespace)
	}
	if b.token != "" {
		request.Header.Set("X-Vault-Token", b.token)
	}
	response, err := b.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || output == nil {
		return response.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return response.StatusCode, errors.New("invalid OpenBao response size")
	}
	return response.StatusCode, json.Unmarshal(data, output)
}

func readFile(name string, limit int) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return "", err
	}
	if len(raw) > limit {
		return "", errors.New("credential or trust chain exceeds its installation bound")
	}
	return string(raw), nil
}
