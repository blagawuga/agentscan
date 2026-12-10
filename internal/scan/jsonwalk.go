package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// jsonVisit is called for every string value in a JSON document with its
// structural path (e.g. "permissions.allow[2]") and the byte offset just past
// the value's closing quote.
type jsonVisit func(path, val string, endOffset int)

// walkJSON visits every string value in a JSON document. It is order-aware and
// offset-tracking, which encoding/json's struct decoding cannot give us.
func walkJSON(data []byte, visit jsonVisit) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkValue(dec, "", visit); err != nil {
		return err
	}
	// Reject trailing non-whitespace so malformed files fall back to line scan.
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}

func walkValue(dec *json.Decoder, path string, visit jsonVisit) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		if s, ok := tok.(string); ok {
			visit(path, s, int(dec.InputOffset()))
		}
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := kt.(string)
			child := key
			if path != "" {
				child = path + "." + key
			}
			if err := walkValue(dec, child, visit); err != nil {
				return err
			}
		}
		_, err = dec.Token() // consume '}'
		return err
	case '[':
		i := 0
		for dec.More() {
			child := fmt.Sprintf("%s[%d]", path, i)
			if err := walkValue(dec, child, visit); err != nil {
				return err
			}
			i++
		}
		_, err = dec.Token() // consume ']'
		return err
	}
	return nil
}
