// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
)

const utcLayout = "2006-01-02T15:04:05.000000000Z"

var (
	errMalformedEvidence = errors.New("malformed owner read-back")
	wireIDPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	referencePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	wireDigestPattern    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	rawMessageType       = reflect.TypeFor[json.RawMessage]()
	jsonFields           sync.Map
)

func jcsDigest(raw []byte) (string, error) {
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

type decimal int64

func (d decimal) MarshalJSON() ([]byte, error) {
	if d < 0 {
		return nil, errMalformedEvidence
	}
	return json.Marshal(strconv.FormatInt(int64(d), 10))
}

func (d *decimal) UnmarshalJSON(raw []byte) error {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return errMalformedEvidence
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 0 || strconv.FormatInt(number, 10) != value {
		return errMalformedEvidence
	}
	*d = decimal(number)
	return nil
}

type timestamp struct{ time.Time }

func (t timestamp) MarshalJSON() ([]byte, error) {
	if t.IsZero() || t.Year() <= 0 || t.Year() > 9999 {
		return nil, errMalformedEvidence
	}
	return json.Marshal(t.UTC().Format(utcLayout))
}

func (t *timestamp) UnmarshalJSON(raw []byte) error {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return errMalformedEvidence
	}
	parsed, err := time.Parse(utcLayout, value)
	if err != nil || parsed.IsZero() || parsed.Year() <= 0 || parsed.Format(utcLayout) != value {
		return errMalformedEvidence
	}
	t.Time = parsed.UTC()
	return nil
}

// decodeObject validates JSON spelling and rejects duplicate keys and null
// before decoding into the closed wire shape. RawMessage fields still get
// structural checks. Their kind-specific keys are checked by decodeData.
func decodeObject(raw []byte, dest any) error {
	if !utf8.Valid(raw) {
		return errMalformedEvidence
	}
	lex := json.NewDecoder(bytes.NewReader(raw))
	lex.UseNumber()
	start, err := lex.Token()
	if err != nil || start != json.Delim('{') {
		return errMalformedEvidence
	}
	if err := checkToken(lex, start, reflect.TypeOf(dest), 1); err != nil {
		return err
	}
	if _, err := lex.Token(); !errors.Is(err, io.EOF) {
		return errMalformedEvidence
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		return errMalformedEvidence
	}
	return nil
}

func checkToken(dec *json.Decoder, token json.Token, shape reflect.Type, depth int) error {
	if token == nil || depth > 32 {
		return errMalformedEvidence
	}
	for shape != nil && shape.Kind() == reflect.Pointer {
		shape = shape.Elem()
	}
	if shape == rawMessageType {
		shape = nil
	}
	switch token {
	case json.Delim('{'):
		var fields map[string]reflect.Type
		if shape != nil {
			if shape.Kind() != reflect.Struct {
				return errMalformedEvidence
			}
			fields = knownJSONFields(shape)
		}
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return errMalformedEvidence
			}
			field, known := fields[name]
			if _, repeated := seen[name]; repeated || (shape != nil && !known) {
				return errMalformedEvidence
			}
			seen[name] = struct{}{}
			value, err := dec.Token()
			if err != nil || checkToken(dec, value, field, depth+1) != nil {
				return errMalformedEvidence
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return errMalformedEvidence
		}
	case json.Delim('['):
		var elem reflect.Type
		if shape != nil {
			if shape.Kind() != reflect.Slice && shape.Kind() != reflect.Array {
				return errMalformedEvidence
			}
			elem = shape.Elem()
		}
		for dec.More() {
			value, err := dec.Token()
			if err != nil || checkToken(dec, value, elem, depth+1) != nil {
				return errMalformedEvidence
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return errMalformedEvidence
		}
	case json.Delim('}'), json.Delim(']'):
		return errMalformedEvidence
	}
	return nil
}

func knownJSONFields(shape reflect.Type) map[string]reflect.Type {
	if cached, ok := jsonFields.Load(shape); ok {
		return cached.(map[string]reflect.Type)
	}
	fields := make(map[string]reflect.Type, shape.NumField())
	for i := 0; i < shape.NumField(); i++ {
		field := shape.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.IsExported() && name != "-" {
			if name == "" {
				name = field.Name
			}
			fields[name] = field.Type
		}
	}
	jsonFields.Store(shape, fields)
	return fields
}
