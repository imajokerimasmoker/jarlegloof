package dkim2

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/textproto"
	"strings"
	"time"

	"github.com/emersion/go-milter"
)

// MilterConfig contains configuration options for the DKIM2 milter
type MilterConfig struct {
	Mode         string // "sign", "verify", or "both"
	Domain       string // Signing domain
	Selector     string // Selector name
	PrivateKey   Signer // Loaded signer
	HeadersToSign []string // Custom list of headers to sign, optional
	Resolver     DNSResolver // DNS resolver for verifying
}

// MailSession holds the state of a single SMTP transaction
type MailSession struct {
	Headers      []Header
	Body         bytes.Buffer
	MailFrom     string
	RcptTo       []string
	HeadersEnded bool
}

// dkim2Milter implements the milter.Milter interface
type dkim2Milter struct {
	config  *MilterConfig
	session *MailSession
}

// NewMilter creates a new DKIM2 milter
func NewMilter(config *MilterConfig) milter.Milter {
	if config.Resolver == nil {
		config.Resolver = stdResolver{}
	}
	return &dkim2Milter{config: config}
}

// Connect implements milter.Milter
func (m *dkim2Milter) Connect(host string, family string, port uint16, addr net.IP, mod *milter.Modifier) (milter.Response, error) {
	m.session = &MailSession{}
	return milter.RespContinue, nil
}

// Helo implements milter.Milter
func (m *dkim2Milter) Helo(name string, mod *milter.Modifier) (milter.Response, error) {
	return milter.RespContinue, nil
}

// MailFrom implements milter.Milter
func (m *dkim2Milter) MailFrom(from string, mod *milter.Modifier) (milter.Response, error) {
	if m.session == nil {
		m.session = &MailSession{}
	}
	m.session.MailFrom = from
	return milter.RespContinue, nil
}

// RcptTo implements milter.Milter
func (m *dkim2Milter) RcptTo(rcptTo string, mod *milter.Modifier) (milter.Response, error) {
	if m.session == nil {
		m.session = &MailSession{}
	}
	m.session.RcptTo = append(m.session.RcptTo, rcptTo)
	return milter.RespContinue, nil
}

// Header implements milter.Milter
func (m *dkim2Milter) Header(name string, value string, mod *milter.Modifier) (milter.Response, error) {
	if m.session == nil {
		m.session = &MailSession{}
	}
	m.session.Headers = append(m.session.Headers, Header{
		Name:     name,
		Value:    value,
		FullName: name,
	})
	return milter.RespContinue, nil
}

// Headers implements milter.Milter
func (m *dkim2Milter) Headers(h textproto.MIMEHeader, mod *milter.Modifier) (milter.Response, error) {
	if m.session == nil {
		m.session = &MailSession{}
	}
	m.session.HeadersEnded = true
	return milter.RespContinue, nil
}

// BodyChunk implements milter.Milter
func (m *dkim2Milter) BodyChunk(chunk []byte, mod *milter.Modifier) (milter.Response, error) {
	if m.session == nil {
		m.session = &MailSession{}
	}
	m.session.Body.Write(chunk)
	return milter.RespContinue, nil
}

// Body implements milter.Milter
func (m *dkim2Milter) Body(mod *milter.Modifier) (milter.Response, error) {
	if m.session == nil {
		return milter.RespAccept, nil
	}

	mode := strings.ToLower(m.config.Mode)

	// Perform verification first if verifying
	var authResults string
	var verErr error
	if mode == "verify" || mode == "both" {
		authResults, verErr = m.verifyMessage(m.session)
		if verErr != nil {
			log.Printf("Verification error: %v", verErr)
		}
		// If verification returned a header, we add it
		if authResults != "" {
			_ = mod.AddHeader("Authentication-Results", authResults)
		}
	}

	// Perform signing if signing
	if mode == "sign" || mode == "both" {
		if m.config.PrivateKey != nil && m.config.Domain != "" && m.config.Selector != "" {
			err := m.signMessage(m.session, mod)
			if err != nil {
				log.Printf("Signing error: %v", err)
			}
		} else {
			log.Printf("Skipping signing: missing private key, domain, or selector in config")
		}
	}

	return milter.RespAccept, nil
}

// Abort implements milter.Milter
func (m *dkim2Milter) Abort(mod *milter.Modifier) error {
	m.session = nil
	return nil
}

// verifyMessage verifies DKIM2 signatures and returns Authentication-Results header content and an error if verification fails
func (m *dkim2Milter) verifyMessage(session *MailSession) (string, error) {
	// Find DKIM2-Signature and Message-Instance headers
	var sigHeaders []Header
	var miHeaders []Header
	for _, h := range session.Headers {
		name := strings.ToLower(h.Name)
		if name == "dkim2-signature" {
			sigHeaders = append(sigHeaders, h)
		} else if name == "message-instance" {
			miHeaders = append(miHeaders, h)
		}
	}

	if len(sigHeaders) == 0 {
		return "dkim2=none (no signatures)", nil
	}

	// Parse highest numbered signature (most recent)
	sortHeadersByTag(sigHeaders, "i")
	mostRecentSig := sigHeaders[len(sigHeaders)-1]
	tags := ParseTagList(mostRecentSig.Value)

	iVal := tags["i"]
	mVal := tags["m"]
	dVal := tags["d"]
	sVal := tags["s"] // selector:algorithm:signature
	tVal := tags["t"]

	if iVal == "" || mVal == "" || dVal == "" || sVal == "" || tVal == "" {
		return "dkim2=permerror (missing required tags in signature)", errors.New("missing required tags in signature")
	}

	// Check timestamp (expired)
	var timestamp int64
	_, err := fmt.Sscanf(tVal, "%d", &timestamp)
	if err == nil {
		if time.Now().Unix()-timestamp > 14*24*3600 {
			return fmt.Sprintf("dkim2=fail (signature expired, domain=%s)", dVal), fmt.Errorf("signature expired")
		}
	}

	// Fetch public key
	// s tag format in signature: s=selector:algorithm:signature
	sParts := strings.Split(sVal, ":")
	if len(sParts) < 3 {
		return fmt.Sprintf("dkim2=permerror (invalid s tag format, domain=%s)", dVal), fmt.Errorf("invalid s tag format")
	}
	selector := strings.TrimSpace(sParts[0])
	alg := strings.TrimSpace(sParts[1])
	sigB64 := strings.TrimSpace(sParts[2])

	pubRecord, err := FetchPublicKey(m.config.Resolver, dVal, selector)
	if err != nil {
		return fmt.Sprintf("dkim2=permerror (public key lookup failed for selector %s domain %s)", selector, dVal), err
	}

	pubKeyBase64 := pubRecord["p"]
	if pubKeyBase64 == "" {
		return fmt.Sprintf("dkim2=permerror (public key revoked for selector %s domain %s)", selector, dVal), errors.New("public key revoked")
	}

	// Reconstruct incomplete signature for canonicalization (remove signature value from s tag)
	sEmpty := fmt.Sprintf("%s:%s:", selector, alg)
	tagsEmpty := make(map[string]string)
	for k, v := range tags {
		if k == "s" {
			tagsEmpty[k] = sEmpty
		} else {
			tagsEmpty[k] = v
		}
	}
	incompleteVal := FormatTagList(tagsEmpty, []string{"i", "m", "t", "d", "s"})

	incompleteSig := Header{
		Name:  "DKIM2-Signature",
		Value: incompleteVal,
	}

	bodyHash := HashBody(session.Body.Bytes())
	headerHash := HashHeaders(session.Headers)

	// Compare message instance
	sortHeadersByTag(miHeaders, "m")
	if len(miHeaders) == 0 {
		return fmt.Sprintf("dkim2=fail (missing Message-Instance, domain=%s)", dVal), errors.New("missing Message-Instance")
	}
	mostRecentMI := miHeaders[len(miHeaders)-1]
	miTags := ParseTagList(mostRecentMI.Value)

	hTag := miTags["h"]
	hParts := strings.Split(hTag, ":")
	if len(hParts) < 3 {
		return fmt.Sprintf("dkim2=permerror (invalid h tag in Message-Instance, domain=%s)", dVal), errors.New("invalid h tag")
	}
	miHeaderHash := hParts[1]
	miBodyHash := hParts[2]

	if miHeaderHash != headerHash {
		return fmt.Sprintf("dkim2=fail (header hash mismatch, domain=%s)", dVal), errors.New("header hash mismatch")
	}
	if miBodyHash != bodyHash {
		return fmt.Sprintf("dkim2=fail (body hash mismatch, domain=%s)", dVal), errors.New("body hash mismatch")
	}

	// Re-canonicalize headers signed by DKIM2-Signature
	var precedingMI []Header
	for _, h := range miHeaders {
		precedingMI = append(precedingMI, h)
	}
	var precedingSig []Header
	for _, h := range sigHeaders {
		if h.Value != mostRecentSig.Value {
			precedingSig = append(precedingSig, h)
		}
	}

	canonMsg := CanonicalizeForSigning(precedingMI, precedingSig, incompleteSig)
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Sprintf("dkim2=permerror (failed to decode signature, domain=%s)", dVal), err
	}

	err = VerifySignatureWithSig([]byte(canonMsg), sigBytes, alg, pubKeyBase64)
	if err != nil {
		return fmt.Sprintf("dkim2=fail (invalid signature, domain=%s)", dVal), err
	}

	return fmt.Sprintf("dkim2=pass (verified signature, domain=%s, selector=%s)", dVal, selector), nil
}

// signMessage signs the email and adds Message-Instance and DKIM2-Signature headers
func (m *dkim2Milter) signMessage(session *MailSession, mod *milter.Modifier) error {
	bodyHash := HashBody(session.Body.Bytes())
	headerHash := HashHeaders(session.Headers)

	// Find any pre-existing Message-Instance and DKIM2-Signature headers
	var preMI []Header
	var preSig []Header
	for _, h := range session.Headers {
		name := strings.ToLower(h.Name)
		if name == "message-instance" {
			preMI = append(preMI, h)
		} else if name == "dkim2-signature" {
			preSig = append(preSig, h)
		}
	}

	nextM := len(preMI) + 1
	nextI := len(preSig) + 1

	needMI := true
	if len(preMI) > 0 {
		sortHeadersByTag(preMI, "m")
		highestMI := preMI[len(preMI)-1]
		miTags := ParseTagList(highestMI.Value)
		hTag := miTags["h"]
		hParts := strings.Split(hTag, ":")
		if len(hParts) >= 3 && hParts[1] == headerHash && hParts[2] == bodyHash {
			needMI = false
			nextM = len(preMI) // Keep using the highest m version for signature
		}
	}

	var newMIHeader Header
	if needMI {
		miTags := map[string]string{
			"m": fmt.Sprintf("%d", nextM),
			"h": fmt.Sprintf("sha256:%s:%s", headerHash, bodyHash),
		}
		miVal := FormatTagList(miTags, []string{"m", "h"})
		_ = mod.AddHeader("Message-Instance", miVal)
		newMIHeader = Header{Name: "Message-Instance", Value: miVal}
		preMI = append(preMI, newMIHeader)
	}

	// Prepare incomplete DKIM2-Signature
	t := fmt.Sprintf("%d", time.Now().Unix())

	// Format envelope values (reverse-path / forward-path)
	mfB64 := base64.StdEncoding.EncodeToString([]byte(session.MailFrom))
	var rtParts []string
	for _, rt := range session.RcptTo {
		rtParts = append(rtParts, base64.StdEncoding.EncodeToString([]byte(rt)))
	}
	rtB64 := strings.Join(rtParts, ",")

	sigTags := map[string]string{
		"i":  fmt.Sprintf("%d", nextI),
		"m":  fmt.Sprintf("%d", nextM),
		"t":  t,
		"d":  m.config.Domain,
		"mf": mfB64,
		"rt": rtB64,
		"s":  fmt.Sprintf("%s:%s:", m.config.Selector, m.config.PrivateKey.Algorithm()), // incomplete
	}

	sigValEmpty := FormatTagList(sigTags, []string{"i", "m", "t", "mf", "rt", "d", "s"})
	incompleteSigHeader := Header{Name: "DKIM2-Signature", Value: sigValEmpty}

	canonMsg := CanonicalizeForSigning(preMI, preSig, incompleteSigHeader)

	sigBytes, err := m.config.PrivateKey.Sign([]byte(canonMsg))
	if err != nil {
		return fmt.Errorf("failed to generate signature: %w", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	sigTags["s"] = fmt.Sprintf("%s:%s:%s", m.config.Selector, m.config.PrivateKey.Algorithm(), sigB64)
	sigValComplete := FormatTagList(sigTags, []string{"i", "m", "t", "mf", "rt", "d", "s"})

	_ = mod.AddHeader("DKIM2-Signature", sigValComplete)
	return nil
}

// FormatMailAddress formats <addr> for envelope
func FormatMailAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if !strings.HasPrefix(addr, "<") {
		addr = "<" + addr
	}
	if !strings.HasSuffix(addr, ">") {
		addr = addr + ">"
	}
	return addr
}
