package ossignserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Provider "login" signs with a person's own identity instead of a CI
// token. The CLI signs in through the browser against the server's admin
// URL (auth.cli on the server), receives a CLI login token on a loopback
// address, and exchanges it for a signing token of a few minutes under the
// server's user policies. The login is kept in the same file as osscli
// login, so either tool's login serves both.

// cliTokenPrefix marks CLI login tokens.
const cliTokenPrefix = "oscl_"

// SigningTokenResponse is the response of POST /api/v1/admin/cli/signing-token.
type SigningTokenResponse struct {
	TokenResponse
	Policy    string `json:"policy"`
	PublicURL string `json:"publicUrl"`
}

// storedLogin is one entry of the logins file.
type storedLogin struct {
	AccessToken string    `json:"accessToken"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Login       string    `json:"login"`
	Role        string    `json:"role,omitempty"`
	PublicURL   string    `json:"publicUrl,omitempty"`
}

// loginsPath is ~/.ossign/logins.json, next to the ossign CLI's config.yaml
// (OSSIGN_LOGINS_FILE overrides). The file is keyed by server URL.
func loginsPath() (string, error) {
	if p := os.Getenv("OSSIGN_LOGINS_FILE"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ossign", "logins.json"), nil
}

func readLogins() (map[string]storedLogin, error) {
	p, err := loginsPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]storedLogin{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]storedLogin{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return out, nil
}

func saveLogin(server string, l storedLogin) error {
	m, err := readLogins()
	if err != nil {
		return err
	}
	m[server] = l
	p, err := loginsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(m, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (k *Key) adminURL() string {
	if k.opts.AdminURL != "" {
		return strings.TrimRight(k.opts.AdminURL, "/")
	}
	return strings.TrimRight(k.opts.URL, "/")
}

// loginToken gets a signing token with the person's CLI login, signing in
// through the browser when there is no valid login.
func (k *Key) loginToken(ctx context.Context) error {
	admin := k.adminURL()
	if k.login == "" {
		if m, err := readLogins(); err == nil {
			if l, ok := m[admin]; ok && time.Until(l.ExpiresAt) > time.Minute {
				k.login = l.AccessToken
			}
		}
	}
	for attempt := 0; ; attempt++ {
		if k.login == "" {
			l, err := browserLogin(ctx, admin, k.http, !k.opts.NoBrowser)
			if err != nil {
				return err
			}
			if err := saveLogin(admin, l); err != nil {
				slog.Warn("Could not keep the OSSign Server login", "error", err)
			}
			k.login = l.AccessToken
		}
		resp, status, err := k.requestSigningToken(ctx, admin)
		if status == http.StatusUnauthorized && attempt == 0 {
			// The stored login expired or was revoked: sign in again.
			k.login = ""
			continue
		}
		if err != nil {
			return fmt.Errorf("getting a signing token from OSSign Server: %w", err)
		}
		if resp.TestMode {
			slog.Warn("Policy is in test mode, signing with a self-signed TEST certificate")
		}
		k.token = &resp.TokenResponse
		return nil
	}
}

func (k *Key) requestSigningToken(ctx context.Context, admin string) (*SigningTokenResponse, int, error) {
	body, _ := json.Marshal(map[string]string{"key": k.opts.Key})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, admin+"/api/"+APIVersion+"/admin/cli/signing-token", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Authorization", "Bearer "+k.login)
	resp, err := k.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, apiError(resp.StatusCode, data)
	}
	var out SigningTokenResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, resp.StatusCode, err
	}
	if out.AccessToken == "" {
		return nil, resp.StatusCode, errors.New("the server returned an empty signing token")
	}
	return &out, resp.StatusCode, nil
}

func apiError(status int, data []byte) error {
	var e ErrorResponse
	if json.Unmarshal(data, &e) == nil && e.Error != "" {
		return fmt.Errorf("%d %s: %s", status, e.Error, e.Message)
	}
	return fmt.Errorf("unexpected status %d: %s", status, strings.TrimSpace(string(data)))
}

func randomB64(n int) string {
	buf := make([]byte, n)
	rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// browserLogin signs a person in to the OSSign Server at admin through the
// browser and returns the CLI login. It listens on 127.0.0.1, sends the
// browser to /auth/cli/login and redeems the code it gets back with its
// PKCE verifier.
func browserLogin(ctx context.Context, admin string, client *http.Client, openBrowser bool) (storedLogin, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return storedLogin{}, err
	}
	defer ln.Close()
	redirect := "http://" + ln.Addr().String() + "/callback"
	verifier, state := randomB64(32), randomB64(16)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"redirect_uri": {redirect}, "state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	target := admin + "/auth/cli/login?" + q.Encode()

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		p := r.URL.Query()
		var res result
		switch {
		case p.Get("state") != state:
			res.err = errors.New("the login answered with a different state; start again")
		case p.Get("error") != "":
			res.err = fmt.Errorf("login refused: %s", strings.TrimSpace(p.Get("error")+": "+p.Get("error_description")))
		case p.Get("code") == "":
			res.err = errors.New("the login returned no code")
		default:
			res.code = p.Get("code")
		}
		msg := "You are signed in. You can close this window and return to the terminal."
		if res.err != nil {
			msg = res.err.Error()
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>OSSign</title><body style=\"font-family:sans-serif;display:flex;height:90vh;align-items:center;justify-content:center\"><p>%s</p>", html.EscapeString(msg))
		select {
		case done <- res:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	fmt.Fprintf(os.Stderr, "Sign in to %s in your browser:\n\n  %s\n\n", admin, target)
	if openBrowser {
		_ = openURL(target)
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var res result
	select {
	case res = <-done:
	case <-wait.Done():
		return storedLogin{}, errors.New("timed out waiting for the browser login")
	}
	if res.err != nil {
		return storedLogin{}, res.err
	}

	body, _ := json.Marshal(map[string]string{"code": res.code, "codeVerifier": verifier, "redirectUri": redirect})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, admin+"/api/"+APIVersion+"/admin/cli/token", bytes.NewReader(body))
	if err != nil {
		return storedLogin{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return storedLogin{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return storedLogin{}, fmt.Errorf("completing the login: %w", apiError(resp.StatusCode, data))
	}
	var l storedLogin
	if err := json.Unmarshal(data, &l); err != nil {
		return storedLogin{}, err
	}
	if !strings.HasPrefix(l.AccessToken, cliTokenPrefix) {
		return storedLogin{}, errors.New("the server returned no CLI login token")
	}
	return l, nil
}

func openURL(u string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", u).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	default:
		return exec.Command("xdg-open", u).Start()
	}
}
