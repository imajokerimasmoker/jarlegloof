package dkim2

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/ed25519"
)

// Algorithm names
const (
	AlgRSASHA256     = "rsa-sha256"
	AlgEd25519SHA256 = "ed25519-sha256"
	AlgMLDSA44       = "mldsa44"
	AlgMLDSA65       = "mldsa65"
	AlgMLDSA87       = "mldsa87"
)

// Signer interface for DKIM2 keys
type Signer interface {
	Sign(msg []byte) ([]byte, error)
	Algorithm() string
}

type rsaSigner struct {
	key *rsa.PrivateKey
}

func (s *rsaSigner) Algorithm() string { return AlgRSASHA256 }
func (s *rsaSigner) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, h[:])
}

type ed25519Signer struct {
	key ed25519.PrivateKey
}

func (s *ed25519Signer) Algorithm() string { return AlgEd25519SHA256 }
func (s *ed25519Signer) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	return ed25519.Sign(s.key, h[:]), nil
}

type mldsa44Signer struct {
	key *mldsa44.PrivateKey
}

func (s *mldsa44Signer) Algorithm() string { return AlgMLDSA44 }
func (s *mldsa44Signer) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	// Sign using crypto.Signer implementation or direct Sign call
	sig, err := s.key.Sign(rand.Reader, h[:], crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	return sig, nil
}

type mldsa65Signer struct {
	key *mldsa65.PrivateKey
}

func (s *mldsa65Signer) Algorithm() string { return AlgMLDSA65 }
func (s *mldsa65Signer) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	sig, err := s.key.Sign(rand.Reader, h[:], crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	return sig, nil
}

type mldsa87Signer struct {
	key *mldsa87.PrivateKey
}

func (s *mldsa87Signer) Algorithm() string { return AlgMLDSA87 }
func (s *mldsa87Signer) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	sig, err := s.key.Sign(rand.Reader, h[:], crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// ParsePrivateKey parses PEM private keys of various formats
func ParsePrivateKey(pemData []byte) (Signer, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("failed to parse PEM block")
	}

	// Try custom ML-DSA PEM blocks first, or check block headers
	switch block.Type {
	case "ML-DSA-44 PRIVATE KEY":
		var pk mldsa44.PrivateKey
		if err := pk.UnmarshalBinary(block.Bytes); err != nil {
			return nil, fmt.Errorf("failed to unmarshal ML-DSA-44 private key: %w", err)
		}
		return &mldsa44Signer{key: &pk}, nil
	case "ML-DSA-65 PRIVATE KEY":
		var pk mldsa65.PrivateKey
		if err := pk.UnmarshalBinary(block.Bytes); err != nil {
			return nil, fmt.Errorf("failed to unmarshal ML-DSA-65 private key: %w", err)
		}
		return &mldsa65Signer{key: &pk}, nil
	case "ML-DSA-87 PRIVATE KEY":
		var pk mldsa87.PrivateKey
		if err := pk.UnmarshalBinary(block.Bytes); err != nil {
			return nil, fmt.Errorf("failed to unmarshal ML-DSA-87 private key: %w", err)
		}
		return &mldsa87Signer{key: &pk}, nil
	case "ED25519 PRIVATE KEY":
		if len(block.Bytes) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid Ed25519 private key length: %d", len(block.Bytes))
		}
		return &ed25519Signer{key: ed25519.PrivateKey(block.Bytes)}, nil
	}

	// Try standard PKCS8/PKCS1 parsers
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		switch k := key.(type) {
		case *rsa.PrivateKey:
			return &rsaSigner{key: k}, nil
		case ed25519.PrivateKey:
			return &ed25519Signer{key: k}, nil
		default:
			return nil, fmt.Errorf("unsupported PKCS8 private key type: %T", k)
		}
	}

	if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return &rsaSigner{key: rsaKey}, nil
	}

	return nil, errors.New("unsupported private key format")
}

// GenerateKeyPair generates a new public/private keypair for the given algorithm
func GenerateKeyPair(alg string) (pemPriv []byte, txtPubRecord string, err error) {
	var privBytes []byte
	var pubBytes []byte
	var blockType string
	var keyType string

	switch alg {
	case AlgRSASHA256:
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, "", err
		}
		privBytes = x509.MarshalPKCS1PrivateKey(priv)
		pubBytes = x509.MarshalPKCS1PublicKey(&priv.PublicKey)
		blockType = "RSA PRIVATE KEY"
		keyType = "rsa"
	case AlgEd25519SHA256:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		privBytes = priv
		pubBytes = pub
		blockType = "ED25519 PRIVATE KEY"
		keyType = "ed25519"
	case AlgMLDSA44:
		pub, priv, err := mldsa44.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		privBytes = priv.Bytes()
		pubBytes = pub.Bytes()
		blockType = "ML-DSA-44 PRIVATE KEY"
		keyType = "mldsa44"
	case AlgMLDSA65:
		pub, priv, err := mldsa65.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		privBytes = priv.Bytes()
		pubBytes = pub.Bytes()
		blockType = "ML-DSA-65 PRIVATE KEY"
		keyType = "mldsa65"
	case AlgMLDSA87:
		pub, priv, err := mldsa87.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		privBytes = priv.Bytes()
		pubBytes = pub.Bytes()
		blockType = "ML-DSA-87 PRIVATE KEY"
		keyType = "mldsa87"
	default:
		return nil, "", fmt.Errorf("unsupported algorithm: %s", alg)
	}

	pemPriv = pem.EncodeToMemory(&pem.Block{
		Type:  blockType,
		Bytes: privBytes,
	})

	pubBase64 := base64.StdEncoding.EncodeToString(pubBytes)
	txtPubRecord = fmt.Sprintf("v=DKIM1; k=%s; p=%s", keyType, pubBase64)

	return pemPriv, txtPubRecord, nil
}

// DNSResolver represents a way to look up TXT records
type DNSResolver interface {
	LookupTXT(host string) ([]string, error)
}

type stdResolver struct{}

func (stdResolver) LookupTXT(host string) ([]string, error) {
	return net.LookupTXT(host)
}

// VerifySignatureWithSig verifies a signature with actual signature bytes
func VerifySignatureWithSig(msg []byte, sig []byte, alg string, pubKeyBase64 string) error {
	pubBytes, err := base64.StdEncoding.DecodeString(pubKeyBase64)
	if err != nil {
		return fmt.Errorf("failed to decode public key base64: %v", err)
	}

	h := sha256.Sum256(msg)

	switch alg {
	case AlgRSASHA256:
		pub, err := x509.ParsePKCS1PublicKey(pubBytes)
		if err != nil {
			parsed, err := x509.ParsePKIXPublicKey(pubBytes)
			if err != nil {
				return fmt.Errorf("failed to parse RSA public key: %v", err)
			}
			var ok bool
			pub, ok = parsed.(*rsa.PublicKey)
			if !ok {
				return errors.New("not an RSA public key")
			}
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)

	case AlgEd25519SHA256:
		if len(pubBytes) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid Ed25519 public key size: %d", len(pubBytes))
		}
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), h[:], sig) {
			return errors.New("invalid Ed25519-SHA256 signature")
		}
		return nil

	case AlgMLDSA44:
		var pub mldsa44.PublicKey
		if err := pub.UnmarshalBinary(pubBytes); err != nil {
			return fmt.Errorf("failed to unmarshal ML-DSA-44 public key: %w", err)
		}
		if !mldsa44.Verify(&pub, h[:], nil, sig) {
			return errors.New("invalid ML-DSA-44 signature")
		}
		return nil

	case AlgMLDSA65:
		var pub mldsa65.PublicKey
		if err := pub.UnmarshalBinary(pubBytes); err != nil {
			return fmt.Errorf("failed to unmarshal ML-DSA-65 public key: %w", err)
		}
		if !mldsa65.Verify(&pub, h[:], nil, sig) {
			return errors.New("invalid ML-DSA-65 signature")
		}
		return nil

	case AlgMLDSA87:
		var pub mldsa87.PublicKey
		if err := pub.UnmarshalBinary(pubBytes); err != nil {
			return fmt.Errorf("failed to unmarshal ML-DSA-87 public key: %w", err)
		}
		if !mldsa87.Verify(&pub, h[:], nil, sig) {
			return errors.New("invalid ML-DSA-87 signature")
		}
		return nil

	default:
		return fmt.Errorf("unsupported verification algorithm: %s", alg)
	}
}

// FetchPublicKey queries the DNS for a DKIM2 public key record
func FetchPublicKey(resolver DNSResolver, domain string, selector string) (map[string]string, error) {
	if resolver == nil {
		resolver = stdResolver{}
	}
	host := fmt.Sprintf("%s._domainkey.%s", selector, domain)
	records, err := resolver.LookupTXT(host)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup failed: %w", err)
	}
	if len(records) == 0 {
		return nil, errors.New("no public key records found")
	}
	if len(records) > 1 {
		return nil, errors.New("multiple public key records found")
	}

	// Concatenate record strings if TXT record is split
	fullRecord := strings.Join(records, "")
	tags := ParseTagList(fullRecord)
	return tags, nil
}
