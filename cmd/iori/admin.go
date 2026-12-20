// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	adminUsage = `Usage:
  iori admin register --email EMAIL
  iori admin console
  iori admin attach --port PORT register --email EMAIL
  iori admin attach --port PORT console
  iori admin vault-intent close --env ID --intent ID --reason CODE --ticket ID --idempotency-key KEY
    --api-url HTTPS_ORIGIN --peer-uri SPIFFE_URI --ca-file PATH
    --client-cert-file PATH --client-key-file PATH --token-file PATH
  iori admin vault-intent close --env ID --intent ID --reason CODE --ticket ID --idempotency-key KEY
    --api-url HTTPS_ORIGIN --peer-uri SPIFFE_URI --credentials-stdin
  iori admin database-qualification install --config PATH --evidence PATH

Console commands: iori project grant --help, iori workload --help, iori web check --help.
Reasons: initiator_unavailable, outcome_unverifiable, incident_stop.`

	closePath       = "/v1/vault-intents:close"
	requestTimeout  = 8 * time.Second
	maxRequestSize  = 4 << 10
	maxResponseSize = 16 << 10
	maxCertFileSize = 256 << 10
	maxKeyFileSize  = 64 << 10
)

type vaultIntentCloseOptions struct {
	input                                              ioriclient.VaultIntentCloseInput
	origin, peer, caFile, certFile, keyFile, tokenFile string
	credentialsStdin                                   bool
}

var errOperatorTokenRead = errors.New("cannot read the protected Iori operator token file")

func runAdmin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "register":
			return runAdminRegister(ctx, args[1:], stdin, stdout, stderr)
		case "console":
			return runAdminConsole(ctx, args[1:], stdin, stdout, stderr)
		case "attach":
			return runAdminAttach(ctx, args[1:], stdin, stdout, stderr)
		case "tunnel-worker":
			if len(args) != 1 || os.Getenv(adminTunnelWorkerEnv) != "enabled" {
				return 2
			}
			return runAdminTunnelWorker(ctx, stdin, stdout, stderr)
		case "init-workspace":
			if len(args) != 1 || prepareAdminWorkspace(adminWorkRoot) != nil {
				fmt.Fprintln(stderr, "Cannot initialize the private Iori workspace.")
				return 2
			}
			return 0
		}
	}
	if len(args) == 1 && args[0] == "pod" {
		return runAdminPod(ctx)
	}
	if len(args) != 0 && args[0] == "database-qualification" {
		return runDatabaseQualification(ctx, args[1:], stdout, stderr)
	}
	opts, err := parseVaultIntentCloseOptions(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, adminUsage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	payload, err := opts.input.Encode()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	material, err := opts.readCredentials(stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		if opts.credentialsStdin || errors.Is(err, errOperatorTokenRead) {
			return 3
		}
		return 2
	}
	defer clear(material.PrivateKey)
	defer clear(material.Token)
	client, err := opts.client(material)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	token := material.Token
	if trimmed, ok := bytes.CutSuffix(token, []byte("\n")); ok {
		token = bytes.TrimSuffix(trimmed, []byte("\r"))
	}
	bearer := string(token)
	if !ioriclient.ValidMutationCredentials(bearer, opts.input.IdempotencyKey) {
		fmt.Fprintln(stderr, "invalid Iori operator credential")
		return 3
	}

	raw, status, err := client.PostMutation(ctx, payload, bearer, opts.input.IdempotencyKey)
	if err != nil {
		return unknownOutcome(ctx, stderr)
	}
	defer clear(raw)
	if status != http.StatusOK {
		err := ioriclient.DecodeVaultIntentCloseError(raw, status)
		if errors.Is(err, ioriclient.ErrAmbiguous) {
			return unknownOutcome(ctx, stderr)
		}
		fmt.Fprintln(stderr, err)
		return ioriclient.ExitCode(err)
	}
	op, err := ioriclient.DecodeVaultIntentClose(raw, opts.input)
	if err != nil || ctx.Err() != nil {
		return unknownOutcome(ctx, stderr)
	}
	result, err := protojson.Marshal(op)
	if err == nil {
		_, err = stdout.Write(append(result, '\n'))
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori close receipt")
		return 1
	}
	return 0
}

func unknownOutcome(ctx context.Context, stderr io.Writer) int {
	fmt.Fprintln(stderr, "Iori Vault intent close outcome is unknown. Retry the exact request with the same idempotency key.")
	if errors.Is(ctx.Err(), context.Canceled) {
		return 130
	}
	return 10
}

func parseVaultIntentCloseOptions(args []string) (vaultIntentCloseOptions, error) {
	var opts vaultIntentCloseOptions
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return opts, flag.ErrHelp
	}
	if len(args) < 2 || args[0] != "vault-intent" || args[1] != "close" {
		return opts, errors.New("unknown admin command. Use iori admin --help")
	}
	flags := newCommandFlags("admin vault-intent close")
	flags.StringVar(&opts.input.EnvironmentID, "env", "", "exact Environment ID")
	flags.StringVar(&opts.input.IntentID, "intent", "", "original Vault intent ID")
	flags.StringVar(&opts.input.Reason, "reason", "", "close reason")
	flags.StringVar(&opts.input.TicketID, "ticket", "", "investigation ticket ID")
	flags.StringVar(&opts.input.IdempotencyKey, "idempotency-key", "", "stable retry key")
	flags.StringVar(&opts.origin, "api-url", "", "maintenance HTTPS origin")
	flags.StringVar(&opts.peer, "peer-uri", "", "exact maintenance SPIFFE URI")
	flags.StringVar(&opts.caFile, "ca-file", "", "explicit server trust bundle")
	flags.StringVar(&opts.certFile, "client-cert-file", "", "maintenance client certificate chain")
	flags.StringVar(&opts.keyFile, "client-key-file", "", "protected client private key")
	flags.StringVar(&opts.tokenFile, "token-file", "", "protected original operator bearer")
	flags.BoolVar(&opts.credentialsStdin, "credentials-stdin", false, "read one JSON object containing base64-encoded CA, client certificate, key and operator token")
	if err := flags.parse(args[2:]); err != nil {
		return opts, err
	}
	if opts.origin == "" || opts.peer == "" {
		return opts, flags.argumentError("vault-intent close requires --api-url and --peer-uri")
	}
	for _, path := range []string{opts.caFile, opts.certFile, opts.keyFile, opts.tokenFile} {
		if opts.credentialsStdin == (path != "") {
			return opts, errors.New("choose protected files or --credentials-stdin for operator credentials")
		}
	}
	return opts, nil
}

type adminCredentials struct {
	CA          []byte `json:"ca"`
	Certificate []byte `json:"certificate"`
	PrivateKey  []byte `json:"privateKey"`
	Token       []byte `json:"token"`
}

func (opts vaultIntentCloseOptions) readCredentials(stdin io.Reader) (adminCredentials, error) {
	var material adminCredentials
	if opts.credentialsStdin {
		const limit = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(stdin, limit+1))
		defer clear(raw)
		if err != nil || len(raw) > limit {
			return adminCredentials{}, errors.New("cannot read Iori operator credentials from stdin")
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		var extra json.RawMessage
		if decoder.Decode(&material) != nil || decoder.Decode(&extra) != io.EOF ||
			len(material.CA) == 0 || len(material.CA) > maxCertFileSize ||
			len(material.Certificate) == 0 || len(material.Certificate) > maxCertFileSize ||
			len(material.PrivateKey) == 0 || len(material.PrivateKey) > maxKeyFileSize ||
			len(material.Token) == 0 || len(material.Token) > ioriclient.MaxOriginalBearerBytes+2 {
			clear(material.PrivateKey)
			clear(material.Token)
			clear(extra)
			return adminCredentials{}, errors.New("invalid Iori operator credentials on stdin")
		}
		return material, nil
	}
	for _, file := range []struct {
		path, label string
		limit       int
		private     bool
		data        *[]byte
	}{
		{opts.caFile, "Iori maintenance CA", maxCertFileSize, false, &material.CA},
		{opts.certFile, "Iori maintenance certificate", maxCertFileSize, false, &material.Certificate},
		{opts.keyFile, "Iori maintenance key", maxKeyFileSize, true, &material.PrivateKey},
	} {
		data, err := trustedfile.Read(file.path, file.limit, file.private)
		if err != nil {
			return adminCredentials{}, fmt.Errorf("cannot read the protected %s file", file.label)
		}
		*file.data = data
	}
	token, err := trustedfile.Read(opts.tokenFile, ioriclient.MaxOriginalBearerBytes+2, true)
	if err != nil {
		clear(material.PrivateKey)
		return adminCredentials{}, errOperatorTokenRead
	}
	material.Token = token
	return material, nil
}

func (opts vaultIntentCloseOptions) client(material adminCredentials) (*ownerhttp.Client, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(material.CA) {
		return nil, errors.New("invalid Iori maintenance CA bundle")
	}
	pair, err := tls.X509KeyPair(material.Certificate, material.PrivateKey)
	if err != nil {
		return nil, errors.New("invalid Iori maintenance TLS key pair")
	}
	return ownerhttp.New(ownerhttp.Config{
		Origin: opts.origin, Path: closePath, PeerURI: opts.peer, RootCAs: roots,
		ClientCertificate: pair, Timeout: requestTimeout, RequestLimit: maxRequestSize, ResponseLimit: maxResponseSize,
	})
}
