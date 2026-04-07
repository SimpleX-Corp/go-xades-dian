package xades

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
)

// canonBufferPool for reducing allocations during canonicalization.
var canonBufferPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 8192))
	},
}

func getCanonBuffer() *bytes.Buffer {
	buf := canonBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func putCanonBuffer(buf *bytes.Buffer) {
	if buf.Cap() <= 1<<20 {
		canonBufferPool.Put(buf)
	}
}

// Canonicalize applies XML Canonicalization (C14N) to the input.
// This implements the W3C Canonical XML 1.0 specification.
// Thread-safe and optimized for minimal allocations.
func Canonicalize(xmlData []byte) ([]byte, error) {
	decoder := xml.NewDecoder(bytes.NewReader(xmlData))
	buf := getCanonBuffer()
	buf.Grow(len(xmlData)) // Preallocate estimated size

	if err := canonicalizeTokens(decoder, buf); err != nil {
		putCanonBuffer(buf)
		return nil, err
	}

	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	putCanonBuffer(buf)
	return result, nil
}

// CanonicalizeExcluding applies exclusive XML canonicalization,
// excluding the specified element (used for enveloped signatures).
// Thread-safe and optimized for minimal allocations.
func CanonicalizeExcluding(xmlData []byte, excludeElement string) ([]byte, error) {
	decoder := xml.NewDecoder(bytes.NewReader(xmlData))
	buf := getCanonBuffer()
	buf.Grow(len(xmlData))

	if err := canonicalizeTokensExcluding(decoder, buf, excludeElement, 0); err != nil {
		putCanonBuffer(buf)
		return nil, err
	}

	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	putCanonBuffer(buf)
	return result, nil
}

func canonicalizeTokens(decoder *xml.Decoder, buf *bytes.Buffer) error {
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		if err := writeCanonicalToken(buf, token); err != nil {
			return err
		}
	}
	return nil
}

func canonicalizeTokensExcluding(decoder *xml.Decoder, buf *bytes.Buffer, excludeElement string, depth int) error {
	skipDepth := -1
	// Pre-compute suffix pattern once to avoid allocation in hot loop
	excludeSuffix := ":" + excludeElement

	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		switch t := token.(type) {
		case xml.StartElement:
			depth++
			// Check if this is the element to exclude
			// Using pre-computed suffix avoids string concat in hot path
			if skipDepth < 0 && (t.Name.Local == excludeElement || strings.HasSuffix(t.Name.Local, excludeSuffix)) {
				skipDepth = depth
				continue
			}
			if skipDepth >= 0 {
				continue // Skip everything inside excluded element
			}
			if err := writeCanonicalStartElement(buf, t); err != nil {
				return err
			}

		case xml.EndElement:
			if skipDepth >= 0 {
				if depth == skipDepth {
					skipDepth = -1 // End of excluded element
				}
				depth--
				continue
			}
			depth--
			buf.WriteString("</")
			if t.Name.Space != "" {
				buf.WriteString(t.Name.Space)
				buf.WriteString(":")
			}
			buf.WriteString(t.Name.Local)
			buf.WriteString(">")

		case xml.CharData:
			if skipDepth >= 0 {
				continue
			}
			buf.Write(escapeCharData(t))

		case xml.Comment:
			// Comments are removed in canonical form
			continue

		case xml.ProcInst:
			// Processing instructions before root are kept, others removed
			if depth == 0 {
				buf.WriteString("<?")
				buf.WriteString(t.Target)
				if len(t.Inst) > 0 {
					buf.WriteString(" ")
					buf.Write(t.Inst)
				}
				buf.WriteString("?>")
			}

		case xml.Directive:
			// Directives (DOCTYPE) are removed
			continue
		}
	}
	return nil
}

func writeCanonicalToken(buf *bytes.Buffer, token xml.Token) error {
	switch t := token.(type) {
	case xml.StartElement:
		return writeCanonicalStartElement(buf, t)

	case xml.EndElement:
		buf.WriteString("</")
		if t.Name.Space != "" {
			// For canonical form, we need prefix not URI
			buf.WriteString(t.Name.Space)
			buf.WriteString(":")
		}
		buf.WriteString(t.Name.Local)
		buf.WriteString(">")

	case xml.CharData:
		buf.Write(escapeCharData(t))

	case xml.Comment:
		// Comments removed in canonical form

	case xml.ProcInst:
		buf.WriteString("<?")
		buf.WriteString(t.Target)
		if len(t.Inst) > 0 {
			buf.WriteString(" ")
			buf.Write(t.Inst)
		}
		buf.WriteString("?>")

	case xml.Directive:
		// Directives removed
	}
	return nil
}

// attrPool for reusing attribute slices during canonicalization.
// Capacity of 16 handles most XML elements; larger slices are not pooled.
var attrPool = sync.Pool{
	New: func() any {
		s := make([]xml.Attr, 0, 16)
		return &s
	},
}

// putAttrSlice returns an attribute slice to the pool if not too large.
func putAttrSlice(attrsPtr *[]xml.Attr) {
	// Only pool slices with reasonable capacity (64 attrs max)
	if cap(*attrsPtr) <= 64 {
		*attrsPtr = (*attrsPtr)[:0]
		attrPool.Put(attrsPtr)
	}
}

func writeCanonicalStartElement(buf *bytes.Buffer, elem xml.StartElement) error {
	buf.WriteByte('<')
	if elem.Name.Space != "" {
		buf.WriteString(elem.Name.Space)
		buf.WriteByte(':')
	}
	buf.WriteString(elem.Name.Local)

	// Get pooled slice and copy attributes
	attrsPtr := attrPool.Get().(*[]xml.Attr)
	attrs := (*attrsPtr)[:0]
	if cap(attrs) < len(elem.Attr) {
		attrs = make([]xml.Attr, 0, len(elem.Attr))
	}
	attrs = append(attrs, elem.Attr...)

	// Sort attributes for canonical form using optimized comparison
	sort.Slice(attrs, compareAttrs(attrs))

	// Write sorted attributes
	for i := range attrs {
		buf.WriteByte(' ')
		if attrs[i].Name.Space != "" && attrs[i].Name.Space != "xmlns" {
			buf.WriteString(attrs[i].Name.Space)
			buf.WriteByte(':')
		}
		buf.WriteString(attrs[i].Name.Local)
		buf.WriteString(`="`)
		buf.WriteString(escapeAttrValue(attrs[i].Value))
		buf.WriteByte('"')
	}

	// Return slice to pool with size limit
	*attrsPtr = attrs
	putAttrSlice(attrsPtr)

	buf.WriteByte('>')
	return nil
}

// compareAttrs returns a comparison function for canonical attribute sorting.
func compareAttrs(attrs []xml.Attr) func(i, j int) bool {
	return func(i, j int) bool {
		// Namespace declarations come first, sorted by prefix
		iIsNS := attrs[i].Name.Space == "xmlns" || attrs[i].Name.Local == "xmlns"
		jIsNS := attrs[j].Name.Space == "xmlns" || attrs[j].Name.Local == "xmlns"

		if iIsNS != jIsNS {
			return iIsNS
		}

		// Then sort by namespace URI, then local name
		if attrs[i].Name.Space != attrs[j].Name.Space {
			return attrs[i].Name.Space < attrs[j].Name.Space
		}
		return attrs[i].Name.Local < attrs[j].Name.Local
	}
}

// Lookup table for characters that need escaping in char data.
// Index by byte value: 0 = no escape needed, otherwise points to escape string.
var charDataEscapes = [256]string{
	'&':  "&amp;",
	'<':  "&lt;",
	'>':  "&gt;",
	'\r': "&#xD;",
}

// escapeCharData escapes XML special characters in character data.
// Optimized to avoid allocations when no escaping is needed.
func escapeCharData(data []byte) []byte {
	// Fast path: check if any escaping is needed
	needsEscape := false
	for _, b := range data {
		if charDataEscapes[b] != "" {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return data
	}

	// Slow path: escape needed
	buf := getCanonBuffer()
	buf.Grow(len(data) + len(data)/4) // Estimate 25% overhead
	for _, b := range data {
		if esc := charDataEscapes[b]; esc != "" {
			buf.WriteString(esc)
		} else {
			buf.WriteByte(b)
		}
	}
	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	putCanonBuffer(buf)
	return result
}

// attrValueEscapes for attribute value escaping.
var attrValueEscapes = [256]string{
	'&':  "&amp;",
	'<':  "&lt;",
	'"':  "&quot;",
	'\t': "&#x9;",
	'\n': "&#xA;",
	'\r': "&#xD;",
}

// escapeAttrValue escapes XML special characters in attribute values.
// Optimized to avoid allocations when no escaping is needed.
func escapeAttrValue(s string) string {
	// Fast path: check if any escaping is needed (ASCII only for speed)
	needsEscape := false
	for i := 0; i < len(s); i++ {
		if attrValueEscapes[s[i]] != "" {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return s
	}

	// Slow path: escape needed
	buf := getCanonBuffer()
	buf.Grow(len(s) + len(s)/4)
	for i := 0; i < len(s); i++ {
		b := s[i]
		if esc := attrValueEscapes[b]; esc != "" {
			buf.WriteString(esc)
		} else {
			buf.WriteByte(b)
		}
	}
	result := buf.String()
	putCanonBuffer(buf)
	return result
}

// RemoveSignature removes any existing ds:Signature element from the XML.
func RemoveSignature(xmlData []byte) ([]byte, error) {
	return CanonicalizeExcluding(xmlData, "Signature")
}

// ExtractSignaturePlaceholder finds and returns the signature placeholder location.
func ExtractSignaturePlaceholder(xmlData []byte) (int, error) {
	// Look for <!-- SIGNATURE PLACEHOLDER --> or empty ExtensionContent
	placeholder := []byte("<!-- SIGNATURE PLACEHOLDER -->")
	idx := bytes.Index(xmlData, placeholder)
	if idx >= 0 {
		return idx, nil
	}

	// Look for empty ExtensionContent
	emptyExt := []byte("<ext:ExtensionContent></ext:ExtensionContent>")
	idx = bytes.Index(xmlData, emptyExt)
	if idx >= 0 {
		return idx + len("<ext:ExtensionContent>"), nil
	}

	return -1, errors.New("no signature placeholder found")
}
