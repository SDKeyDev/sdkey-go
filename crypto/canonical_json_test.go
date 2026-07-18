package crypto_test

import (
	"testing"

	"github.com/SDKeyDev/sdkey-go/crypto"
)

func TestCanonicalizeSortsObjectKeysLexicographically(t *testing.T) {
	got, err := crypto.Canonicalize(map[string]any{"b": 1, "a": 2})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":2,"b":1}`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCanonicalizeEncodesNullFields(t *testing.T) {
	got, err := crypto.Canonicalize(map[string]any{"a": 1, "b": nil})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":1,"b":null}`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCanonicalizeEncodesNestedStructuresWithoutWhitespace(t *testing.T) {
	got, err := crypto.Canonicalize(map[string]any{
		"z": []any{true, nil, "x"},
		"m": map[string]any{"k": 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"m":{"k":0},"z":[true,null,"x"]}`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCanonicalJSONReturnsUTF8Bytes(t *testing.T) {
	got, err := crypto.CanonicalJSON(map[string]any{"a": 1})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":1}` {
		t.Fatalf("got %q", got)
	}
}

func TestCanonicalizeDoesNotEscapeSlash(t *testing.T) {
	got, err := crypto.Canonicalize(map[string]any{"path": "a/b"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"path":"a/b"}`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
