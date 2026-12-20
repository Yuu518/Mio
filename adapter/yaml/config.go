package yaml

import (
	"bytes"
	"encoding"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type Node = yaml.Node

func DecodeConfig(raw []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return errors.New("expected one YAML document")
	}
	c := checker{fields: make(map[reflect.Type]map[string]reflect.Type)}
	if err := c.check(doc.Content[0], reflect.TypeOf(out), ""); err != nil {
		return err
	}
	return doc.Decode(out)
}

type checker struct {
	fields map[reflect.Type]map[string]reflect.Type
}

func (c *checker) fieldsFor(t reflect.Type) map[string]reflect.Type {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if fields := c.fields[t]; fields != nil {
		return fields
	}
	fields := map[string]reflect.Type{}
	c.fields[t] = fields
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, opt, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if opt == "inline" {
			for key, typ := range c.fieldsFor(f.Type) {
				fields[key] = typ
			}
		} else if name != "" && name != "-" {
			fields[name] = f.Type
		}
	}
	return fields
}

func (c *checker) check(n *yaml.Node, t reflect.Type, path string) error {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if n.Kind == yaml.AliasNode && n.Alias.Kind == yaml.ScalarNode {
		n = n.Alias
	}
	invalid := func(want string) error { return fmt.Errorf("%s (line %d): expected %s", path, n.Line, want) }
	switch {
	case n.Kind == yaml.MappingNode && (t.Kind() == reflect.Map || t.Kind() == reflect.Struct && len(c.fieldsFor(t)) != 0):
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.ShortTag() != "!!str" {
				return invalid("string keys")
			}
			key := k.Value
			next := key
			if path != "" {
				next = path + "." + key
			}
			if seen[key] {
				return fmt.Errorf("%s (line %d): duplicate key", next, k.Line)
			}
			seen[key] = true
			var field reflect.Type
			if t.Kind() == reflect.Map {
				field = t.Elem()
			} else {
				field = c.fieldsFor(t)[key]
			}
			if field == nil {
				return fmt.Errorf("%s (line %d): field %s not found", next, k.Line, key)
			}
			if err := c.check(v, field, next); err != nil {
				return err
			}
		}
	case t.Kind() == reflect.Struct && len(c.fieldsFor(t)) > 0 && !reflect.PointerTo(t).Implements(reflect.TypeFor[encoding.TextUnmarshaler]()):
		return invalid("a mapping")
	case t.Kind() == reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			return invalid("a list")
		}
		for i, v := range n.Content {
			if err := c.check(v, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case n.Kind != yaml.ScalarNode || n.ShortTag() == "!!null":
		return invalid(t.String())
	case reflect.PointerTo(t).Implements(reflect.TypeFor[encoding.TextUnmarshaler]()) || reflect.PointerTo(t).Implements(reflect.TypeFor[yaml.Unmarshaler]()):
		if err := n.Decode(reflect.New(t).Interface()); err != nil {
			return fmt.Errorf("%s (line %d): %w", path, n.Line, err)
		}
	case t == reflect.TypeFor[time.Duration]():
		if _, err := time.ParseDuration(n.Value); n.ShortTag() != "!!str" || err != nil {
			return invalid("a duration such as 5s")
		}
	case t.Kind() == reflect.String:
		if n.ShortTag() != "!!str" {
			return invalid("a string")
		}
	case t.Kind() == reflect.Bool:
		if n.ShortTag() != "!!bool" {
			return invalid("true or false")
		}
	case t.Kind() == reflect.Float64:
		if n.ShortTag() != "!!float" && n.ShortTag() != "!!int" {
			return invalid("a number")
		}
	default:
		if n.ShortTag() != "!!int" || n.Decode(reflect.New(t).Interface()) != nil {
			return invalid(t.String())
		}
	}
	return nil
}
