// Package authority caps the actions of one service for its entire lifetime.
package authority

import (
	"bytes"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

type Mode string

const (
	Disabled Mode = "disabled"
	Observe  Mode = "observe"
	Shadow   Mode = "shadow"
	Enforce  Mode = "enforce"
)

func Modes() []Mode { return []Mode{Disabled, Observe, Shadow, Enforce} }

// Parse inspects the original document. Decoding directly into a struct loses
// the distinction between an absent field and an explicit null.
func Parse(data []byte) (Mode, error) {
	d := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	invalid := errors.New("invalid authority configuration")
	if d.Decode(&doc) != nil || len(doc.Content) != 1 || d.Decode(&yaml.Node{}) != io.EOF {
		return "", invalid
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return "", invalid
	}
	var mode Mode
	for i := 0; i < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.ShortTag() == "!!merge" {
			return "", invalid
		}
		if k.Value != "authority" {
			continue
		}
		if mode != "" || v.Kind != yaml.MappingNode || len(v.Content) != 2 || v.Content[0].Value != "mode" || v.Content[0].Kind != yaml.ScalarNode {
			return "", invalid
		}
		val := v.Content[1]
		if val.Kind != yaml.ScalarNode || val.ShortTag() != "!!str" {
			return "", invalid
		}
		mode = Mode(val.Value)
		switch mode {
		case Disabled, Observe, Shadow, Enforce:
		default:
			return "", invalid
		}
	}
	if mode == "" {
		mode = Observe
	}
	return mode, nil
}
