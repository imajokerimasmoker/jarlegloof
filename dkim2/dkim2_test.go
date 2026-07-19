package dkim2

import (
	"testing"
)

func TestCanonicalizeBody(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"", "\r\n"},
		{"\n", "\r\n"},
		{"\r\n", "\r\n"},
		{"\r\n\r\n", "\r\n"},
		{"hello\nworld", "hello\r\nworld\r\n"},
		{"hello\nworld\n\n\n", "hello\r\nworld\r\n"},
		{"hello\r\nworld\r\n\r\n", "hello\r\nworld\r\n"},
	}

	for _, tt := range tests {
		got := CanonicalizeBody([]byte(tt.input))
		if string(got) != tt.expected {
			t.Errorf("CanonicalizeBody(%q) = %q; expected %q", tt.input, string(got), tt.expected)
		}
	}
}

func TestIsIgnoredHeader(t *testing.T) {
	ignored := []string{
		"Received",
		"Return-Path",
		"DKIM-Signature",
		"Authentication-Results",
		"Delivered-To",
		"X-Custom-Header",
		"ARC-Seal",
	}
	for _, h := range ignored {
		if !IsIgnoredHeader(h) {
			t.Errorf("Expected IsIgnoredHeader(%q) to be true", h)
		}
	}

	notIgnored := []string{
		"From",
		"To",
		"Subject",
		"Date",
		"Content-Type",
	}
	for _, h := range notIgnored {
		if IsIgnoredHeader(h) {
			t.Errorf("Expected IsIgnoredHeader(%q) to be false", h)
		}
	}
}

func TestCleanWSP(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"hello  world", "hello world"},
		{"hello\t\tworld", "hello world"},
		{"  hello   world  ", " hello world "},
	}
	for _, tt := range tests {
		got := CleanWSP(tt.input)
		if got != tt.expected {
			t.Errorf("CleanWSP(%q) = %q; expected %q", tt.input, got, tt.expected)
		}
	}
}

func TestCanonicalizeHeaders(t *testing.T) {
	headers := []Header{
		{Name: "Subject", Value: "Hello World"},
		{Name: "From", Value: "alice@example.com"},
		{Name: "To", Value: "bob@example.com"},
		{Name: "Received", Value: "ignored trace header"},
	}

	// Canonicalization should put in alphabetical order of name, lower-cased name, trailing CRLF
	// "from:alice@example.com\r\nsubject:Hello World\r\nto:bob@example.com\r\n"
	expected := "from:alice@example.com\r\nsubject:Hello World\r\nto:bob@example.com\r\n"
	got := CanonicalizeHeaders(headers)
	if got != expected {
		t.Errorf("CanonicalizeHeaders returned %q; expected %q", got, expected)
	}
}

func TestSignAndVerify_RSA(t *testing.T) {
	privPEM, txtRecord, err := GenerateKeyPair(AlgRSASHA256)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	signer, err := ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey failed: %v", err)
	}

	msg := []byte("Hello, world of DKIM2!")
	sig, err := signer.Sign(msg)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	pubTags := ParseTagList(txtRecord)
	pubKeyBase64 := pubTags["p"]

	err = VerifySignatureWithSig(msg, sig, AlgRSASHA256, pubKeyBase64)
	if err != nil {
		t.Fatalf("VerifySignatureWithSig failed: %v", err)
	}
}

func TestSignAndVerify_Ed25519(t *testing.T) {
	privPEM, txtRecord, err := GenerateKeyPair(AlgEd25519SHA256)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	signer, err := ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey failed: %v", err)
	}

	msg := []byte("Hello, world of DKIM2 with Ed25519!")
	sig, err := signer.Sign(msg)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	pubTags := ParseTagList(txtRecord)
	pubKeyBase64 := pubTags["p"]

	err = VerifySignatureWithSig(msg, sig, AlgEd25519SHA256, pubKeyBase64)
	if err != nil {
		t.Fatalf("VerifySignatureWithSig failed: %v", err)
	}
}

func TestSignAndVerify_MLDSA(t *testing.T) {
	algs := []string{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87}

	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			privPEM, txtRecord, err := GenerateKeyPair(alg)
			if err != nil {
				t.Fatalf("GenerateKeyPair failed: %v", err)
			}

			signer, err := ParsePrivateKey(privPEM)
			if err != nil {
				t.Fatalf("ParsePrivateKey failed: %v", err)
			}

			msg := []byte("Hello, world of DKIM2 with Post-Quantum " + alg + "!")
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			pubTags := ParseTagList(txtRecord)
			pubKeyBase64 := pubTags["p"]

			err = VerifySignatureWithSig(msg, sig, alg, pubKeyBase64)
			if err != nil {
				t.Fatalf("VerifySignatureWithSig failed: %v", err)
			}
		})
	}
}
