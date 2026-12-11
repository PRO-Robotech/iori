// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"

	"go.yaml.in/yaml/v3"
)

var errDeclarationYAML = errors.New("invalid Iori declaration YAML")

// readSpecYAML accepts one data document with JSON-compatible types. The
// caller validates the result against the same descriptor as a JSON file.
func readSpecYAML(raw []byte) ([]byte, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var doc, extra yaml.Node
	if decoder.Decode(&doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 ||
		doc.Content[0].Kind != yaml.MappingNode || decoder.Decode(&extra) != io.EOF {
		return nil, errDeclarationYAML
	}
	value, err := declarationYAMLValue(doc.Content[0], 1)
	if err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func declarationYAMLValue(node *yaml.Node, depth int) (any, error) {
	if depth > 32 || node.Anchor != "" || node.Style&yaml.TaggedStyle != 0 {
		return nil, errDeclarationYAML
	}
	switch node.Kind {
	case yaml.MappingNode:
		fields := make(map[string]any, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Anchor != "" || key.Style&yaml.TaggedStyle != 0 {
				return nil, errDeclarationYAML
			}
			if _, exists := fields[key.Value]; exists {
				return nil, errDeclarationYAML
			}
			value, err := declarationYAMLValue(node.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			fields[key.Value] = value
		}
		return fields, nil
	case yaml.SequenceNode:
		items := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			value, err := declarationYAMLValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		return items, nil
	case yaml.ScalarNode:
		switch node.Tag {
		case "!!str":
			return node.Value, nil
		case "!!bool":
			if node.Value == "true" || node.Value == "false" {
				return node.Value == "true", nil
			}
		case "!!int":
			value, err := strconv.ParseInt(node.Value, 10, 64)
			if err == nil && strconv.FormatInt(value, 10) == node.Value {
				return value, nil
			}
		case "!!null":
			return nil, nil
		}
	}
	return nil, errDeclarationYAML
}
