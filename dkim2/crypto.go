package dkim2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// Header represents a parsed email header field
type Header struct {
	Name     string // Original name
	Value    string // Original value (unfolded/folded as received)
	FullName string // Original full name as received, e.g. "Subject"
}

// CanonicalizeBody implements the DKIM2 simple body canonicalization
func CanonicalizeBody(body []byte) []byte {
	if len(body) == 0 {
		return []byte("\r\n")
	}

	// Remove trailing CR/LF empty lines
	// An empty line is a line of zero length after removal of the line terminator
	lines := bytes.Split(body, []byte("\n"))
	for i := range lines {
		lines[i] = bytes.TrimSuffix(lines[i], []byte("\r"))
	}

	lastNonEmpty := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if len(lines[i]) > 0 {
			lastNonEmpty = i
			break
		}
	}

	if lastNonEmpty == -1 {
		return []byte("\r\n")
	}

	var buf bytes.Buffer
	for i := 0; i <= lastNonEmpty; i++ {
		buf.Write(lines[i])
		buf.Write([]byte("\r\n"))
	}
	return buf.Bytes()
}

// HashBody computes the body hash
func HashBody(body []byte) string {
	canon := CanonicalizeBody(body)
	h := sha256.Sum256(canon)
	return base64.StdEncoding.EncodeToString(h[:])
}

// IsIgnoredHeader checks if a header field is in the ignore list according to Section 4
func IsIgnoredHeader(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "arc-") {
		return true
	}
	if strings.HasPrefix(lower, "x-") {
		return true
	}
	ignored := map[string]bool{
		"authentication-results": true,
		"delivered-to":           true,
		"dkim-signature":         true,
		"received":               true,
		"return-path":            true,
	}
	return ignored[lower]
}

// CleanWSP replaces multiple WSP characters with a single SP
func CleanWSP(val string) string {
	var buf strings.Builder
	inWSP := false
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c == ' ' || c == '\t' {
			if !inWSP {
				buf.WriteByte(' ')
				inWSP = true
			}
		} else {
			buf.WriteByte(c)
			inWSP = false
		}
	}
	return buf.String()
}

// RemoveAllWSP removes all WSP characters completely
func RemoveAllWSP(val string) string {
	var buf strings.Builder
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c != ' ' && c != '\t' {
			buf.WriteByte(c)
		}
	}
	return buf.String()
}

// CanonicalizeHeaderField canonicalizes a single header field for hashing (Section 6.2)
func CanonicalizeHeaderField(h Header) string {
	// Convert name to lowercase
	name := strings.ToLower(h.Name)

	// Unfold all continuation lines (interpret without the CRLF)
	// Replace CRLF followed by WSP with the WSP itself
	unfolded := strings.ReplaceAll(h.Value, "\r\n", "")
	unfolded = strings.ReplaceAll(unfolded, "\n", "")

	// Convert all sequences of one or more WSP to a single SP
	unfolded = CleanWSP(unfolded)

	// Delete all WSP characters at the end of unfolded header field value
	unfolded = strings.TrimRight(unfolded, " \t")

	// Delete any WSP characters remaining before and after the colon
	name = strings.Trim(name, " \t")
	unfolded = strings.TrimLeft(unfolded, " \t")

	return name + ":" + unfolded + "\r\n"
}

// CanonicalizeHeaders hashes the message headers according to Section 6.2
func CanonicalizeHeaders(headers []Header) string {
	var list []string
	// Group headers by name
	byName := make(map[string][]Header)
	for _, h := range headers {
		nameLower := strings.ToLower(h.Name)
		if IsIgnoredHeader(nameLower) {
			continue
		}
		if nameLower == "message-instance" || nameLower == "dkim2-signature" {
			continue
		}
		byName[nameLower] = append(byName[nameLower], h)
	}

	// For sorting header field names alphabetically
	var names []string
	for name := range byName {
		names = append(names, name)
	}
	// Sort names alphabetically
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[i] > names[j] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}

	// Build the canonicalized list
	for _, name := range names {
		group := byName[name]
		// Reverse the order (bottom-up: index 1 is bottom-most, so from last to first)
		for i := len(group) - 1; i >= 0; i-- {
			canon := CanonicalizeHeaderField(group[i])
			list = append(list, canon)
		}
	}

	return strings.Join(list, "")
}

// HashHeaders computes the header fields hash
func HashHeaders(headers []Header) string {
	canon := CanonicalizeHeaders(headers)
	h := sha256.Sum256([]byte(canon))
	return base64.StdEncoding.EncodeToString(h[:])
}

// CanonicalizeForSigning prepares Message-Instance and DKIM2-Signature headers for signing (Section 9.6)
func CanonicalizeForSigning(miHeaders []Header, sigHeaders []Header, incompleteSig Header) string {
	var parts []string

	canonicalizeOne := func(h Header) string {
		name := strings.ToLower(h.Name)
		// Unfold
		val := strings.ReplaceAll(h.Value, "\r\n", "")
		val = strings.ReplaceAll(val, "\n", "")
		// Delete all WSP characters completely
		name = RemoveAllWSP(name)
		val = RemoveAllWSP(val)
		return name + ":" + val + "\r\n"
	}

	// Message-Instance headers in ascending instance (m=) order
	sortHeadersByTag(miHeaders, "m")
	for _, h := range miHeaders {
		parts = append(parts, canonicalizeOne(h))
	}

	// DKIM2-Signature headers in ascending sequence (i=) order
	sortHeadersByTag(sigHeaders, "i")
	for _, h := range sigHeaders {
		parts = append(parts, canonicalizeOne(h))
	}

	// Incomplete DKIM2-Signature header
	parts = append(parts, canonicalizeOne(incompleteSig))

	return strings.Join(parts, "")
}

// Helper to sort headers by integer value of a tag (like "m" or "i")
func sortHeadersByTag(headers []Header, tag string) {
	parseTag := func(h Header) int {
		parts := strings.Split(h.Value, ";")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(strings.ToLower(p), tag+"=") {
				valStr := strings.TrimSpace(p[len(tag)+1:])
				var val int
				fmt.Sscanf(valStr, "%d", &val)
				return val
			}
		}
		return 0
	}

	for i := 0; i < len(headers); i++ {
		for j := i + 1; j < len(headers); j++ {
			if parseTag(headers[i]) > parseTag(headers[j]) {
				headers[i], headers[j] = headers[j], headers[i]
			}
		}
	}
}

// ParseTagList parses a DKIM2 semicolon separated tag list
func ParseTagList(val string) map[string]string {
	tags := make(map[string]string)
	parts := strings.Split(val, ";")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		eq := strings.Index(p, "=")
		if eq == -1 {
			continue
		}
		tagName := strings.ToLower(strings.TrimSpace(p[:eq]))
		tagVal := strings.TrimSpace(p[eq+1:])
		tags[tagName] = tagVal
	}
	return tags
}

// FormatTagList formats a tag map back into a DKIM2 semicolon separated string
func FormatTagList(tags map[string]string, order []string) string {
	var parts []string
	seen := make(map[string]bool)
	for _, k := range order {
		if val, ok := tags[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%s", k, val))
			seen[k] = true
		}
	}
	for k, val := range tags {
		if !seen[k] {
			parts = append(parts, fmt.Sprintf("%s=%s", k, val))
		}
	}
	return strings.Join(parts, "; ")
}
