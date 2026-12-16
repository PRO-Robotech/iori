// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativecreate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const maxDepth = 32

// DecodeObject reads a bounded-depth JSON object without duplicate properties
// or a lossy numeric conversion. The transport bounds the raw byte count.
func DecodeObject(raw []byte) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInvalidObject
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := readValue(decoder, 1)
	document, ok := value.(object)
	if _, trailing := decoder.Token(); err != nil || !ok || !errors.Is(trailing, io.EOF) {
		return nil, ErrInvalidObject
	}
	return document, nil
}

func readValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, ErrInvalidObject
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, ErrInvalidObject
	}
	switch token {
	case json.Delim('{'):
		fields := make(object)
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, ErrInvalidObject
			}
			if _, duplicate := fields[name]; duplicate {
				return nil, ErrInvalidObject
			}
			value, err := readValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			fields[name] = value
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrInvalidObject
		}
		return fields, nil
	case json.Delim('['):
		items := []any{}
		for decoder.More() {
			value, err := readValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrInvalidObject
		}
		return items, nil
	default:
		if _, delimiter := token.(json.Delim); delimiter {
			return nil, ErrInvalidObject
		}
		return token, nil
	}
}
