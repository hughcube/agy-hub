package push

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/hughcube/agy-hub/internal/config"
)

const (
	defaultRecordSize   = 4096
	maxPlaintextBytes   = 3072
	vapidTokenLifetime  = 12 * time.Hour
	defaultVAPIDSubject = "https://github.com/hughcube/agy-hub"
)

// VAPIDKeyPair stores a P-256 ECDSA key pair in unpadded base64url form.
type VAPIDKeyPair struct {
	PublicKey  string `json:"public_key"`  // 65-byte uncompressed P-256 point (0x04 || X || Y)
	PrivateKey string `json:"private_key"` // 32-byte big-endian scalar D
}

// GenerateVAPIDKeyPair creates a fresh NIST P-256 key pair for RFC 8292 VAPID.
func GenerateVAPIDKeyPair() (VAPIDKeyPair, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return VAPIDKeyPair{}, fmt.Errorf("generate P-256 VAPID key: %w", err)
	}
	pubBytes := priv.PublicKey().Bytes()
	privBytes := priv.Bytes()
	if len(pubBytes) != 65 || pubBytes[0] != 0x04 || len(privBytes) != 32 {
		return VAPIDKeyPair{}, errors.New("unexpected P-256 key encoding length")
	}
	return VAPIDKeyPair{
		PublicKey:  base64.RawURLEncoding.EncodeToString(pubBytes),
		PrivateKey: base64.RawURLEncoding.EncodeToString(privBytes),
	}, nil
}

// ParseVAPIDKeyPair validates and converts a stored VAPIDKeyPair into an *ecdsa.PrivateKey and raw 65-byte public key.
func ParseVAPIDKeyPair(kp VAPIDKeyPair) (*ecdsa.PrivateKey, []byte, error) {
	privRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(kp.PrivateKey))
	if err != nil || len(privRaw) != 32 {
		return nil, nil, errors.New("invalid VAPID private key encoding")
	}
	ecdhKey, err := ecdh.P256().NewPrivateKey(privRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid VAPID private key: %w", err)
	}
	derivedPub := ecdhKey.PublicKey().Bytes()
	if len(derivedPub) != 65 || derivedPub[0] != 0x04 {
		return nil, nil, errors.New("invalid derived VAPID public key")
	}
	if strings.TrimSpace(kp.PublicKey) != "" {
		storedPub, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(kp.PublicKey))
		if err != nil || !bytes.Equal(storedPub, derivedPub) {
			return nil, nil, errors.New("VAPID public key does not match private key")
		}
	}
	x := new(big.Int).SetBytes(derivedPub[1:33])
	y := new(big.Int).SetBytes(derivedPub[33:65])
	d := new(big.Int).SetBytes(privRaw)
	ecdsaPriv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     x,
			Y:     y,
		},
		D: d,
	}
	return ecdsaPriv, derivedPub, nil
}

// BuildVAPIDAuthHeader constructs an RFC 8292 Authorization header:
// `vapid t=<ES256-JWT>, k=<base64url-uncompressed-pub>`.
func BuildVAPIDAuthHeader(endpoint, subject string, priv *ecdsa.PrivateKey, pubRaw []byte, now time.Time) (string, error) {
	if priv == nil || len(pubRaw) != 65 || pubRaw[0] != 0x04 {
		return "", errors.New("invalid VAPID key material")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", errors.New("invalid push endpoint for VAPID aud")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && !(scheme == "https" && port == "443") && !(scheme == "http" && port == "80") {
		host += ":" + port
	}
	aud := scheme + "://" + host

	sub := strings.TrimSpace(subject)
	if sub == "" {
		sub = defaultVAPIDSubject
	}
	if err := config.ValidateVAPIDSubject(sub); err != nil {
		return "", fmt.Errorf("invalid VAPID subject: %w", err)
	}

	hdrJSON, _ := json.Marshal(struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
	}{Typ: "JWT", Alg: "ES256"})

	claimsJSON, _ := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}{
		Aud: aud,
		Exp: now.Add(vapidTokenLifetime).Unix(),
		Sub: sub,
	})

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign VAPID JWT: %w", err)
	}
	var sig [64]byte
	r.FillBytes(sig[0:32])
	s.FillBytes(sig[32:64])

	jwtToken := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig[:])
	pubB64 := base64.RawURLEncoding.EncodeToString(pubRaw)
	return "vapid t=" + jwtToken + ", k=" + pubB64, nil
}

// EncryptPayload encrypts plaintext according to RFC 8291 (aes128gcm content encoding).
func EncryptPayload(plaintext, uaPubRaw, authSecret []byte) ([]byte, error) {
	if len(plaintext) > maxPlaintextBytes {
		return nil, fmt.Errorf("push payload too large (%d > %d bytes)", len(plaintext), maxPlaintextBytes)
	}
	asPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral ECDH key: %w", err)
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, fmt.Errorf("generate random salt: %w", err)
	}
	return encryptPayloadWithParams(plaintext, uaPubRaw, authSecret, asPriv.Bytes(), salt[:])
}

// encryptPayloadWithParams implements deterministic RFC 8291 aes128gcm encryption for test-vector verification.
func encryptPayloadWithParams(plaintext, uaPubRaw, authSecret, asPrivRaw, salt []byte) ([]byte, error) {
	if len(uaPubRaw) != 65 || uaPubRaw[0] != 0x04 {
		return nil, errors.New("invalid subscriber p256dh public key")
	}
	if len(authSecret) != 16 {
		return nil, errors.New("invalid subscriber auth secret length")
	}
	if len(salt) != 16 {
		return nil, errors.New("invalid salt length")
	}
	uaPub, err := ecdh.P256().NewPublicKey(uaPubRaw)
	if err != nil {
		return nil, fmt.Errorf("parse subscriber p256dh key: %w", err)
	}
	asPriv, err := ecdh.P256().NewPrivateKey(asPrivRaw)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral private key: %w", err)
	}
	asPubRaw := asPriv.PublicKey().Bytes()

	ecdhSecret, err := asPriv.ECDH(uaPub)
	if err != nil {
		return nil, fmt.Errorf("compute ECDH shared secret: %w", err)
	}

	cek, nonce, err := deriveRFC8291Keys(ecdhSecret, authSecret, uaPubRaw, asPubRaw, salt)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// RFC 8188 single-record padding delimiter 0x02 marks the final record.
	padded := make([]byte, len(plaintext)+1)
	copy(padded, plaintext)
	padded[len(plaintext)] = 0x02

	ciphertext := aead.Seal(nil, nonce, padded, nil)

	// RFC 8188 header: salt(16) || rs(4, BE) || idlen(1=65) || keyid(asPub, 65) || ciphertext
	out := make([]byte, 0, 16+4+1+len(asPubRaw)+len(ciphertext))
	out = append(out, salt...)
	var rsBuf [4]byte
	binary.BigEndian.PutUint32(rsBuf[:], defaultRecordSize)
	out = append(out, rsBuf[:]...)
	out = append(out, byte(len(asPubRaw)))
	out = append(out, asPubRaw...)
	out = append(out, ciphertext...)
	return out, nil
}

// DecryptPayload reverses RFC 8291 aes128gcm encryption (used by unit tests to verify round-trip fidelity).
func DecryptPayload(record, uaPrivRaw, authSecret []byte) ([]byte, error) {
	if len(record) < 16+4+1+65+17 {
		return nil, errors.New("encrypted record too short")
	}
	salt := record[0:16]
	idLen := int(record[20])
	if idLen != 65 || len(record) < 21+idLen+17 {
		return nil, errors.New("invalid aes128gcm keyid length")
	}
	asPubRaw := record[21 : 21+idLen]
	ciphertext := record[21+idLen:]

	uaPriv, err := ecdh.P256().NewPrivateKey(uaPrivRaw)
	if err != nil {
		return nil, err
	}
	asPub, err := ecdh.P256().NewPublicKey(asPubRaw)
	if err != nil {
		return nil, err
	}
	ecdhSecret, err := uaPriv.ECDH(asPub)
	if err != nil {
		return nil, err
	}
	cek, nonce, err := deriveRFC8291Keys(ecdhSecret, authSecret, uaPriv.PublicKey().Bytes(), asPubRaw, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	padded, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	// Strip trailing 0x00 padding bytes and final 0x02 delimiter.
	end := len(padded)
	for end > 0 && padded[end-1] == 0x00 {
		end--
	}
	if end == 0 || padded[end-1] != 0x02 {
		return nil, errors.New("missing RFC 8188 final record delimiter")
	}
	return padded[:end-1], nil
}

func deriveRFC8291Keys(ecdhSecret, authSecret, uaPubRaw, asPubRaw, salt []byte) (cek, nonce []byte, err error) {
	prkKey, err := hkdf.Extract(sha256.New, ecdhSecret, authSecret)
	if err != nil {
		return nil, nil, err
	}
	keyInfo := make([]byte, 0, len("WebPush: info\x00")+len(uaPubRaw)+len(asPubRaw))
	keyInfo = append(keyInfo, "WebPush: info\x00"...)
	keyInfo = append(keyInfo, uaPubRaw...)
	keyInfo = append(keyInfo, asPubRaw...)

	ikm, err := hkdf.Expand(sha256.New, prkKey, string(keyInfo), 32)
	if err != nil {
		return nil, nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, nil, err
	}
	cek, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, nil, err
	}
	return cek, nonce, nil
}
