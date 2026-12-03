// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"unicode/utf8"
)

func decodeConfig(raw []byte, cfg *Config) error {
	if !utf8.Valid(raw) {
		return errors.New("API configuration must be UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	// encoding/json permits case variants and repeated properties when
	// decoding a struct. Check the exact schema at the token boundary.
	if err := checkValue(decoder, reflect.TypeFor[Config](), "API configuration"); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("API configuration must contain one JSON object")
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return errors.New("API configuration has an invalid value")
	}
	return nil
}

func checkValue(decoder *json.Decoder, shape reflect.Type, field string) error {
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
	switch shape.Kind() {
	case reflect.Struct, reflect.Map:
		if token == json.Delim('{') {
			return checkObject(decoder, shape, field)
		}
	case reflect.String:
		if _, ok := token.(string); ok {
			return nil
		}
	case reflect.Int:
		if value, ok := token.(json.Number); ok {
			if _, err := value.Int64(); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("%s has an invalid JSON type or range", field)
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
		if err := checkValue(decoder, property.Type, field+"."+property.Tag.Get("json")); err != nil {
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
		if property.Tag.Get("json") == name {
			return property, true
		}
	}
	return reflect.StructField{}, false
}
