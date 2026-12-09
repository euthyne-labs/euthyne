package otel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
)

const (
	SecretFile   = "otel.secret"
	WhoamiPath   = "/euthyne/v1/whoami"
	proofDomain  = "euthyne/v1/otel-receiver\x00"
	secretBytes  = 32
	maxNonceBody = 1 << 10
)

func Addr(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func NewSecret() (string, error) {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate receiver secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func WriteSecret(home, secret string) error {
	if err := fsutil.EnsurePrivateDir(home); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(home, SecretFile), []byte(secret+"\n"), 0o600); err != nil {
		return fmt.Errorf("save receiver secret: %w", err)
	}
	return nil
}

func ReadSecret(home string) (string, error) {
	path := filepath.Join(home, SecretFile)
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("receiver secret %s has mode %v, want 0600", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(string(raw))
	if len(secret) != 2*secretBytes {
		return "", errors.New("receiver secret is malformed")
	}
	return secret, nil
}

func HeaderValue(secret string) string {
	return "Authorization=Bearer " + secret
}

func Proof(secret, nonce string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(proofDomain + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

func authorized(header, secret string) bool {
	token, ok := strings.CutPrefix(header, "Bearer ")
	return ok && secret != "" && subtle.ConstantTimeCompare([]byte(token), []byte(secret)) == 1
}

type whoami struct {
	Nonce string `json:"nonce,omitempty"`
	Proof string `json:"proof,omitempty"`
}

func IsOurs(ctx context.Context, port int, secret string) bool {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return false
	}
	body, err := json.Marshal(whoami{Nonce: hex.EncodeToString(nonce)})
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+Addr(port)+WhoamiPath, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var got whoami
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, maxNonceBody)).Decode(&got) != nil {
		return false
	}
	return hmac.Equal([]byte(got.Proof), []byte(Proof(secret, hex.EncodeToString(nonce))))
}
