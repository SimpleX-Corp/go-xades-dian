package xades

import (
	"bytes"
	"testing"
)

func TestEscapeCharData(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"simple text", "simple text"},
		{"<tag>", "&lt;tag&gt;"},
		{"a & b", "a &amp; b"},
		{"line\rbreak", "line&#xD;break"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := string(escapeCharData([]byte(tt.input)))
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}

func TestEscapeAttrValue(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"simple", "simple"},
		{"with \"quotes\"", "with &quot;quotes&quot;"},
		{"a & b", "a &amp; b"},
		{"<tag>", "&lt;tag>"},
		{"line\nbreak", "line&#xA;break"},
		{"tab\there", "tab&#x9;here"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := escapeAttrValue(tt.input)
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}

func TestExtractSignaturePlaceholder(t *testing.T) {
	tests := []struct {
		name      string
		xml       string
		wantFound bool
	}{
		{
			name:      "with placeholder comment",
			xml:       `<root><!-- SIGNATURE PLACEHOLDER --></root>`,
			wantFound: true,
		},
		{
			name:      "with empty extension content",
			xml:       `<root><ext:ExtensionContent></ext:ExtensionContent></root>`,
			wantFound: true,
		},
		{
			name:      "no placeholder",
			xml:       `<root><content>data</content></root>`,
			wantFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idx, err := ExtractSignaturePlaceholder([]byte(tt.xml))
			if tt.wantFound {
				if err != nil {
					t.Errorf("expected to find placeholder, got error: %v", err)
				}
				if idx < 0 {
					t.Error("expected positive index")
				}
			} else {
				if err == nil {
					t.Error("expected error when no placeholder")
				}
			}
		})
	}
}

func TestCanonicalizeExcluding(t *testing.T) {
	input := `<root><keep>data</keep><Signature>sig content</Signature><also>keep</also></root>`

	result, err := CanonicalizeExcluding([]byte(input), "Signature")
	if err != nil {
		t.Fatalf("CanonicalizeExcluding error: %v", err)
	}

	// Should not contain Signature element
	if bytes.Contains(result, []byte("Signature")) {
		t.Error("result should not contain Signature element")
	}

	// Should contain other elements
	if !bytes.Contains(result, []byte("keep")) {
		t.Error("result should contain 'keep' element")
	}
	if !bytes.Contains(result, []byte("also")) {
		t.Error("result should contain 'also' element")
	}
}

func TestRemoveSignature(t *testing.T) {
	input := `<Invoice><data>test</data><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">signature</ds:Signature></Invoice>`

	result, err := RemoveSignature([]byte(input))
	if err != nil {
		t.Fatalf("RemoveSignature error: %v", err)
	}

	if bytes.Contains(result, []byte("Signature")) {
		t.Error("result should not contain Signature element")
	}

	if !bytes.Contains(result, []byte("data")) {
		t.Error("result should contain data element")
	}
}
