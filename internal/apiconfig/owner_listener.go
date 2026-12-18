// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func ownerListener(listen ControllerListener, name string, timeout time.Duration) (*http.Server, error) {
	if !validListenerAddress(listen.Address) {
		return nil, fmt.Errorf("%s requires an explicit TCP address and port", name)
	}
	cert, err := loadKeyPair(listen.CertificateFile, listen.KeyFile)
	if err != nil {
		return nil, err
	}
	trustedCallers, err := LoadRoots(listen.ClientCAFile)
	if err != nil {
		return nil, err
	}
	return ownerHTTPServer(listen.Address, &tls.Config{
		Certificates: []tls.Certificate{cert}, ClientCAs: trustedCallers, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS12,
	}, timeout), nil
}

func validListenerAddress(address string) bool {
	host, port, splitErr := net.SplitHostPort(address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	return splitErr == nil && portErr == nil && number != 0 && !strings.ContainsAny(host, " \t\r\n/?#@")
}

func ownerHTTPServer(address string, config *tls.Config, timeout time.Duration) *http.Server {
	return &http.Server{
		Addr: address, TLSConfig: config,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10*time.Second + timeout,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0),
	}
}
