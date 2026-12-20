// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

type config struct {
	marker string
	secret [sha256.Size]byte
	port   string
	pool   *pgxpool.Config
}

var bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+={0,2}$`)

func loadConfig() (config, error) {
	if bindingProvided("MIGRATION_DATABASE_URL") || bindingProvided("MIGRATION_DATABASE_CA") {
		return config{}, errors.New("the HTTP service cannot receive migration credentials")
	}
	marker, err := readBinding("APP_MARKER", 128, true)
	if err != nil {
		return config{}, err
	}
	if strings.TrimSpace(marker) == "" || strings.ContainsFunc(marker, unicode.IsControl) {
		return config{}, errors.New("APP_MARKER must be a short public label")
	}
	token, err := readBinding("APP_WRITE_TOKEN", 256, true)
	if err != nil {
		return config{}, err
	}
	if len(token) < 32 || !bearerToken.MatchString(token) {
		return config{}, errors.New("APP_WRITE_TOKEN must be a bearer token of at least 32 characters")
	}
	dsn, err := readBinding("DATABASE_URL", 8<<10, true)
	if err != nil {
		return config{}, err
	}
	ca, err := readBinding("DATABASE_CA", 64<<10, false)
	if err != nil {
		return config{}, err
	}
	pool, err := postgresConfig(dsn, ca)
	if err != nil {
		return config{}, err
	}
	if pool.ConnConfig.User != "iori_example_app" {
		return config{}, errors.New("DATABASE_URL must select the application runtime login")
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return config{}, errors.New("PORT must be a valid TCP port")
	}
	return config{marker: marker, secret: sha256.Sum256([]byte(token)), port: port, pool: pool}, nil
}

func bindingProvided(name string) bool {
	_, value := os.LookupEnv(name)
	_, file := os.LookupEnv(name + "_FILE")
	return value || file
}

// readBinding accepts the value supplied by the Iori launcher or a plain
// file selected by the operator. Errors name only the configured variable.
func readBinding(name string, limit int, required bool) (string, error) {
	value, inEnv := os.LookupEnv(name)
	path, inFile := os.LookupEnv(name + "_FILE")
	if inEnv && inFile {
		return "", fmt.Errorf("set only one of %s and %s_FILE", name, name)
	}
	if inFile {
		file, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("cannot read %s_FILE", name)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s_FILE must refer to a regular file", name)
		}
		data, err := io.ReadAll(io.LimitReader(file, int64(limit)+3))
		if err != nil {
			return "", fmt.Errorf("cannot read %s_FILE", name)
		}
		value = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	}
	if !required && !inEnv && !inFile {
		return "", nil
	}
	if value == "" || len(value) > limit || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return "", fmt.Errorf("%s must contain a nonempty valid value", name)
	}
	return value, nil
}

func postgresConfig(dsn, ca string) (*pgxpool.Config, error) {
	invalid := errors.New("DATABASE_URL must be a PostgreSQL URL with a host, database, user and password")
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.User == nil ||
		parsed.User.Username() == "" || parsed.Hostname() == "" || len(parsed.Path) < 2 || parsed.Fragment != "" {
		return nil, invalid
	}
	if password, present := parsed.User.Password(); !present || password == "" {
		return nil, invalid
	}
	options, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || len(options["sslmode"]) > 1 {
		return nil, invalid
	}
	mode := options.Get("sslmode")
	if mode == "" {
		mode = "verify-full"
		options.Set("sslmode", mode)
		parsed.RawQuery = options.Encode()
	}
	if mode != "verify-full" && !(mode == "disable" && net.ParseIP(parsed.Hostname()).IsLoopback() && ca == "") {
		return nil, errors.New("DATABASE_URL requires sslmode=verify-full outside loopback development")
	}
	if ca != "" && options.Has("sslrootcert") {
		return nil, errors.New("use DATABASE_CA or the DATABASE_URL sslrootcert option")
	}
	pool, err := pgxpool.ParseConfig(parsed.String())
	if err != nil || pool.ConnConfig.Host != parsed.Hostname() || len(pool.ConnConfig.Fallbacks) != 0 {
		return nil, invalid
	}
	if mode == "verify-full" {
		connectionTLS := pool.ConnConfig.TLSConfig
		if connectionTLS == nil || connectionTLS.InsecureSkipVerify || connectionTLS.ServerName != parsed.Hostname() {
			return nil, errors.New("DATABASE_URL must verify the PostgreSQL TLS hostname")
		}
		connectionTLS.MinVersion = tls.VersionTLS12
		if ca != "" {
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM([]byte(ca)) {
				return nil, errors.New("DATABASE_CA must contain a PostgreSQL CA certificate in PEM format")
			}
			connectionTLS.RootCAs = roots
		}
	}
	pool.MaxConns = 4
	pool.MinConns = 0
	pool.MinIdleConns = 0
	pool.ConnConfig.ConnectTimeout = 2 * time.Second
	return pool, nil
}
