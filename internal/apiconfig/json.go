// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

func decodeConfig(raw []byte, cfg *Config) error {
	return decodeStrictJSON(raw, cfg, "API configuration")
}

func decodeStrictJSON[T any](raw []byte, result *T, label string) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("%s must be UTF-8", label)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	// encoding/json permits case variants and repeated properties when
	// decoding a struct. Check the exact schema at the token boundary.
	if err := checkValue(decoder, reflect.TypeFor[T](), label); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s must contain one JSON object", label)
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return fmt.Errorf("%s has an invalid value", label)
	}
	return nil
}

func checkValue(decoder *json.Decoder, shape reflect.Type, field string) error {
	if shape.Kind() == reflect.Pointer {
		shape = shape.Elem()
	}
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("%s has invalid JSON", field)
	}
	if shape == reflect.TypeFor[Duration]() {
		value, ok := token.(string)
		var duration Duration
		if !ok || duration.UnmarshalText([]byte(value)) != nil {
			return fmt.Errorf("%s requires a positive duration string", field)
		}
		return nil
	}
	if shape == reflect.TypeFor[netip.Addr]() {
		address, ok := token.(string)
		if _, err := netip.ParseAddr(address); !ok || err != nil {
			return fmt.Errorf("%s requires a valid IP address string", field)
		}
		return nil
	}
	switch shape.Kind() {
	case reflect.Struct, reflect.Map:
		if token == json.Delim('{') {
			return checkObject(decoder, shape, field)
		}
	case reflect.Slice:
		if token == json.Delim('[') {
			return checkArray(decoder, shape.Elem(), field)
		}
	case reflect.String:
		if _, ok := token.(string); ok {
			return nil
		}
	case reflect.Bool:
		if _, ok := token.(bool); ok {
			return nil
		}
	case reflect.Uint32:
		if value, ok := token.(json.Number); ok {
			if _, err := strconv.ParseUint(string(value), 10, 32); err == nil {
				return nil
			}
		}
	case reflect.Int, reflect.Int64:
		if value, ok := token.(json.Number); ok {
			if _, err := value.Int64(); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("%s has an invalid JSON type or range", field)
}

func checkArray(decoder *json.Decoder, element reflect.Type, field string) error {
	for decoder.More() {
		if err := checkValue(decoder, element, field+"[]"); err != nil {
			return err
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return fmt.Errorf("%s has an invalid JSON array", field)
	}
	return nil
}

func checkObject(decoder *json.Decoder, shape reflect.Type, field string) error {
	seen := make(map[string]struct{})
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return fmt.Errorf("%s has an invalid JSON property", field)
		}
		if _, duplicate := seen[name]; duplicate {
			return fmt.Errorf("%s has a duplicate JSON property", field)
		}
		seen[name] = struct{}{}

		if shape.Kind() == reflect.Map {
			if err := checkValue(decoder, shape.Elem(), field); err != nil {
				return err
			}
			continue
		}
		property, known := jsonProperty(shape, name)
		if !known {
			return fmt.Errorf("%s has an unknown JSON property", field)
		}
		if err := checkValue(decoder, property.Type, field+"."+name); err != nil {
			return err
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return fmt.Errorf("%s has an invalid JSON object", field)
	}
	return nil
}

func jsonProperty(shape reflect.Type, name string) (reflect.StructField, bool) {
	for index := range shape.NumField() {
		property := shape.Field(index)
		tag, _, _ := strings.Cut(property.Tag.Get("json"), ",")
		if tag != "" && tag != "-" && tag == name {
			return property, true
		}
	}
	return reflect.StructField{}, false
}
