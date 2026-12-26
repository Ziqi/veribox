// SPDX-License-Identifier: Apache-2.0

package veribox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// DecodeStrictJSON parses JSON into generic Go values (map[string]any, []any,
// string, bool, nil, json.Number) while rejecting duplicate object keys at any
// nesting level, unpaired UTF-16 surrogate escapes, trailing tokens, and invalid UTF-8.
func DecodeStrictJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "input is not valid UTF-8"}
	}
	if err := validateNoLoneSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: fmt.Sprintf("trailing token %v after JSON value", tok)}
	}
	return val, nil
}

const maxJSONDepth = 128

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "JSON nesting depth exceeded"}
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: err.Error()}
	}
	return decodeToken(dec, tok, depth)
}

func decodeToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				kTok, err := dec.Token()
				if err != nil {
					return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: err.Error()}
				}
				key, ok := kTok.(string)
				if !ok {
					return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "expected string object key"}
				}
				if _, exists := obj[key]; exists {
					return nil, &VerifyError{Code: ErrDuplicateKey, Seq: -1, Message: fmt.Sprintf("duplicate JSON object key %q", key)}
				}
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "unterminated JSON object"}
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "unterminated JSON array"}
			}
			return arr, nil
		default:
			return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: fmt.Sprintf("unexpected delimiter %q", t)}
		}
	case string:
		if !utf8.ValidString(t) {
			return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "invalid UTF-8 string"}
		}
		return t, nil
	case json.Number, bool, nil:
		return t, nil
	default:
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: fmt.Sprintf("unexpected token type %T", tok)}
	}
}

// Canonicalize encodes a JSON data model value according to RFC 8785 (JCS).
func Canonicalize(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeJSON parses raw JSON strictly (rejecting duplicate keys) and returns
// its RFC 8785 canonical UTF-8 byte sequence.
func CanonicalizeJSON(data []byte) ([]byte, error) {
	v, err := DecodeStrictJSON(data)
	if err != nil {
		return nil, err
	}
	return Canonicalize(v)
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		if err := writeJCSString(buf, val); err != nil {
			return err
		}
	case json.Number:
		raw := string(val)
		if !strings.ContainsAny(raw, ".eE") {
			if raw == "-0" {
				buf.WriteByte('0')
				return nil
			}
			iv, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || iv > MaxSafeInt || iv < -MaxSafeInt {
				return &VerifyError{Code: ErrSchemaInvalid, Seq: -1, Message: fmt.Sprintf("integer %s outside I-JSON safe range", raw)}
			}
			buf.WriteString(strconv.FormatInt(iv, 10))
			return nil
		}
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: fmt.Sprintf("invalid number %q: %v", val, err)}
		}
		s, err := formatES6Float(f)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case float64:
		s, err := formatES6Float(val)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case float32:
		s, err := formatES6Float(float64(val))
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case int:
		iv := int64(val)
		if iv > MaxSafeInt || iv < -MaxSafeInt {
			return &VerifyError{Code: ErrSchemaInvalid, Seq: -1, Message: fmt.Sprintf("integer %d outside I-JSON safe range", val)}
		}
		buf.WriteString(strconv.FormatInt(iv, 10))
	case int64:
		if val > MaxSafeInt || val < -MaxSafeInt {
			return &VerifyError{Code: ErrSchemaInvalid, Seq: -1, Message: fmt.Sprintf("integer %d outside I-JSON safe range", val)}
		}
		buf.WriteString(strconv.FormatInt(val, 10))
	case uint64:
		if val > uint64(MaxSafeInt) {
			return &VerifyError{Code: ErrSchemaInvalid, Seq: -1, Message: fmt.Sprintf("integer %d outside I-JSON safe range", val)}
		}
		buf.WriteString(strconv.FormatUint(val, 10))
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: err.Error()}
		}
		parsed, err := DecodeStrictJSON(raw)
		if err != nil {
			return err
		}
		return writeCanonical(buf, parsed)
	}
	return nil
}

// compareUTF16 implements RFC 8785 Section 3.2.3 UTF-16 code unit ordering.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			if ua[i] < ub[i] {
				return -1
			}
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	return 1
}

// writeJCSString serializes a string according to RFC 8785 Section 3.2.2.2.
func writeJCSString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "invalid UTF-8 string"}
	}
	buf.WriteByte('"')
	for _, r := range s {
		if r >= 0xD800 && r <= 0xDFFF {
			return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "lone surrogate in string"}
		}
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// formatES6Float implements ECMAScript ES6 Number::toString (RFC 8785 Section 3.2.2.3).
func formatES6Float(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "NaN and Infinity are forbidden in RFC 8785"}
	}
	if f == 0 {
		return "0", nil
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	mantissa := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return "", &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: err.Error()}
	}
	digits := strings.ReplaceAll(mantissa, ".", "")
	digits = strings.TrimRight(digits, "0")
	k := len(digits)
	n := exp + 1

	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k), nil
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:], nil
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits, nil
	default:
		expStr := strconv.Itoa(exp)
		if exp >= 0 {
			expStr = "+" + expStr
		}
		if k == 1 {
			return sign + digits + "e" + expStr, nil
		}
		return sign + digits[:1] + "." + digits[1:] + "e" + expStr, nil
	}
}

// validateNoLoneSurrogates scans raw JSON string literals to reject unpaired
// UTF-16 surrogate escapes (\uD800..\uDFFF) before Go's encoding/json replaces
// them with U+FFFD, guaranteeing RFC 8785 / I-JSON parity with Python.
func validateNoLoneSurrogates(data []byte) error {
	inString := false
	n := len(data)
	for i := 0; i < n; i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= n {
			return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "unterminated escape in JSON string"}
		}
		esc := data[i+1]
		if esc != 'u' {
			i++
			continue
		}
		if i+6 > n {
			return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "truncated \\u escape in JSON string"}
		}
		code, ok := parseHex4(data[i+2 : i+6])
		if !ok {
			return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "invalid \\u hex escape in JSON string"}
		}
		if code >= 0xDC00 && code <= 0xDFFF {
			return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: fmt.Sprintf("unpaired low UTF-16 surrogate \\u%04x", code)}
		}
		if code >= 0xD800 && code <= 0xDBFF {
			if i+12 > n || data[i+6] != '\\' || data[i+7] != 'u' {
				return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: fmt.Sprintf("unpaired high UTF-16 surrogate \\u%04x", code)}
			}
			low, ok := parseHex4(data[i+8 : i+12])
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: fmt.Sprintf("unpaired high UTF-16 surrogate \\u%04x", code)}
			}
			i += 11
			continue
		}
		i += 5
	}
	return nil
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var out uint16
	for _, ch := range b {
		out <<= 4
		switch {
		case ch >= '0' && ch <= '9':
			out |= uint16(ch - '0')
		case ch >= 'a' && ch <= 'f':
			out |= uint16(ch - 'a' + 10)
		case ch >= 'A' && ch <= 'F':
			out |= uint16(ch - 'A' + 10)
		default:
			return 0, false
		}
	}
	return out, true
}
