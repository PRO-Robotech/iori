// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package wirejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/PRO-Robotech/iori/internal/apierror"
)

func Validate(raw []byte, shape protoreflect.MessageDescriptor) error {
	if !utf8.Valid(raw) {
		return BadBody("", "FORMAT", "body must be UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := readObject(decoder, shape, "", 1); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return BadBody("", "FORMAT", "body must contain one JSON object")
	}
	return nil
}

func readObject(decoder *json.Decoder, shape protoreflect.MessageDescriptor, path string, depth int) error {
	if depth > 32 {
		return BadBody(path, "LIMIT", "JSON nesting exceeds 32 levels")
	}
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return BadBody(path, "FORMAT", "expected a JSON object")
	}
	seen := make(map[protoreflect.FieldNumber]struct{})
	var declarationSchema string
	for decoder.More() {
		token, err := decoder.Token()
		name, stringName := token.(string)
		if err != nil || !stringName {
			return BadBody(path, "FORMAT", "invalid JSON property")
		}
		field := shape.Fields().ByJSONName(name)
		if field == nil {
			return BadBody(path, "UNKNOWN", "unknown JSON property")
		}
		fieldPath := path + "/" + name
		if _, found := seen[field.Number()]; found {
			return BadBody(fieldPath, "DUPLICATE", "duplicate JSON property")
		}
		seen[field.Number()] = struct{}{}
		if shape.FullName() == "kacho.cloud.iori.v1.ApplicationSpec" && name == "schemaVersion" {
			token, err := decoder.Token()
			version, ok := token.(string)
			if err != nil || !ok {
				return BadBody(fieldPath, "FORMAT", "value has an invalid JSON type or range")
			}
			declarationSchema = version
			continue
		}
		if err := readField(decoder, field, fieldPath, depth+1); err != nil {
			return err
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return BadBody(path, "FORMAT", "invalid JSON object")
	}
	switch shape.FullName() {
	case "kacho.cloud.iori.v1.StringValues":
		if _, present := seen[1]; !present {
			return BadBody(path+"/values", "REQUIRED", "values is required")
		}
	case "kacho.cloud.iori.v1.ApplicationSpec":
		// An explicitly empty repeated field is indistinguishable from an
		// omitted field by the time the request reaches protobuf validation.
		if _, present := seen[3]; present && declarationSchema != "2" {
			return BadBody(path+"/databaseRequests", "UNKNOWN", "database requests require schema version 2")
		}
	}
	return nil
}

func readField(decoder *json.Decoder, field protoreflect.FieldDescriptor, path string, depth int) error {
	if field.IsMap() {
		return readMap(decoder, field, path, depth)
	}
	if !field.IsList() {
		return readValue(decoder, field, path, depth)
	}
	if depth > 32 {
		return BadBody(path, "LIMIT", "JSON nesting exceeds 32 levels")
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return BadBody(path, "FORMAT", "expected a JSON array")
	}
	for i := 0; decoder.More(); i++ {
		if err := readValue(decoder, field, path+"/"+strconv.Itoa(i), depth+1); err != nil {
			return err
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return BadBody(path, "FORMAT", "invalid JSON array")
	}
	return nil
}

func readMap(decoder *json.Decoder, field protoreflect.FieldDescriptor, path string, depth int) error {
	if field.MapKey().Kind() != protoreflect.StringKind {
		return fmt.Errorf("unsupported request map key type for %s", field.FullName())
	}
	if depth > 32 {
		return BadBody(path, "LIMIT", "JSON nesting exceeds 32 levels")
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return BadBody(path, "FORMAT", "expected a JSON object")
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return BadBody(path, "FORMAT", "invalid JSON map key")
		}
		if _, duplicate := seen[name]; duplicate {
			return BadBody(path, "DUPLICATE", "duplicate JSON map key")
		}
		seen[name] = struct{}{}
		if err := readValue(decoder, field.MapValue(), path, depth+1); err != nil {
			return err
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return BadBody(path, "FORMAT", "invalid JSON object")
	}
	return nil
}

func readValue(decoder *json.Decoder, field protoreflect.FieldDescriptor, path string, depth int) error {
	if field.Kind() == protoreflect.MessageKind {
		if field.Message().FullName() == "google.protobuf.Timestamp" {
			token, err := decoder.Token()
			if _, ok := token.(string); err != nil || !ok {
				return BadBody(path, "FORMAT", "expected an RFC 3339 timestamp")
			}
			return nil
		}
		return readObject(decoder, field.Message(), path, depth)
	}
	token, err := decoder.Token()
	if err != nil {
		return BadBody(path, "FORMAT", "invalid JSON value")
	}
	var valid bool
	switch field.Kind() {
	case protoreflect.StringKind:
		_, valid = token.(string)
	case protoreflect.Int32Kind:
		number, ok := token.(json.Number)
		if ok {
			_, err := strconv.ParseInt(string(number), 10, 32)
			valid = err == nil
		}
	case protoreflect.Int64Kind:
		text, ok := token.(string)
		if ok {
			number, err := strconv.ParseInt(text, 10, 64)
			valid = err == nil && strconv.FormatInt(number, 10) == text
		}
	case protoreflect.BoolKind:
		_, valid = token.(bool)
	default:
		return fmt.Errorf("unsupported request descriptor field %s", field.FullName())
	}
	if !valid {
		return BadBody(path, "FORMAT", "value has an invalid JSON type or range")
	}
	return nil
}

func BadBody(path, violation, message string) error {
	return apierror.Field(codes.InvalidArgument, "INVALID_BODY", path, violation, message)
}
