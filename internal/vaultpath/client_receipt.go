// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

const maxDispatchReceiptBytes = ((4<<20)+(64<<10)+2)/3*4 + 256

type dispatchReceipt struct {
	Version    int    `json:"version"`
	AttemptID  string `json:"attemptId"`
	StatusCode int    `json:"statusCode"`
	Body       []byte `json:"body"`
}

// decodeDispatchReceipt accepts exactly the four case-sensitive fields once.
func decodeDispatchReceipt(raw []byte) (dispatchReceipt, bool) {
	if !utf8.Valid(raw) {
		return dispatchReceipt{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return dispatchReceipt{}, false
	}
	var receipt dispatchReceipt
	var encoded string
	fields := map[string]any{
		"version": &receipt.Version, "attemptId": &receipt.AttemptID,
		"statusCode": &receipt.StatusCode, "body": &encoded,
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		destination := fields[name]
		if err != nil || !ok || destination == nil || decoder.Decode(destination) != nil {
			return dispatchReceipt{}, false
		}
		delete(fields, name)
	}
	if close, err := decoder.Token(); err != nil || close != json.Delim('}') || len(fields) != 0 || strings.ContainsAny(encoded, "\r\n") {
		return dispatchReceipt{}, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return dispatchReceipt{}, false
	}
	var err error
	receipt.Body, err = base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(receipt.Body) == 0 {
		return dispatchReceipt{}, false
	}
	return receipt, true
}
