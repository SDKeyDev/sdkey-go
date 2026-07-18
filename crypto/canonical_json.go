package crypto

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// CanonicalJSON returns UTF-8 bytes of the canonical JSON form used for Ed25519.
func CanonicalJSON(value any) ([]byte, error) {
	s, err := Canonicalize(value)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

// Canonicalize encodes value as canonical JSON:
// object keys sorted lexicographically, no insignificant whitespace,
// and forward slashes are not escaped.
func Canonicalize(value any) (string, error) {
	switch v := value.(type) {
	case nil:
		return "null", nil
	case bool:
		if v {
			return "true", nil
		}
		return "false", nil
	case json.Number:
		if v == "" {
			return "", fmt.Errorf("canonicalJson: empty json.Number")
		}
		return string(v), nil
	case int:
		return strconv.FormatInt(int64(v), 10), nil
	case int8:
		return strconv.FormatInt(int64(v), 10), nil
	case int16:
		return strconv.FormatInt(int64(v), 10), nil
	case int32:
		return strconv.FormatInt(int64(v), 10), nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	case uint:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint8:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint16:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint32:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint64:
		return strconv.FormatUint(v, 10), nil
	case float32:
		return canonicalizeFloat(float64(v))
	case float64:
		return canonicalizeFloat(v)
	case string:
		return escapeJSONString(v), nil
	case []any:
		parts := make([]string, len(v))
		for i, item := range v {
			s, err := Canonicalize(item)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			s, err := Canonicalize(v[k])
			if err != nil {
				return "", err
			}
			parts = append(parts, escapeJSONString(k)+":"+s)
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	default:
		return "", fmt.Errorf("canonicalJson: unsupported type %T", value)
	}
}

func canonicalizeFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("canonicalJson: non-finite numbers are not allowed")
	}
	// Match JSON.stringify: whole numbers in the safe integer range have no fraction.
	if f == math.Trunc(f) && math.Abs(f) <= float64(1<<53) {
		return strconv.FormatInt(int64(f), 10), nil
	}
	return strconv.FormatFloat(f, 'g', -1, 64), nil
}

// escapeJSONString produces a JSON string literal without escaping '/'.
// UTF-8 is preserved (like Python json.dumps(ensure_ascii=False) / JSON.stringify).
func escapeJSONString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(fmt.Sprintf(`\u%04x`, c))
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
