package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"git.fossy.my.id/bagas/tunnel-please-controller/internal/db/sqlc/repository"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

type fakeAuthAPIStore struct {
	authStore
	mu          sync.Mutex
	profiles    map[string]*repository.GetUserProfileRow
	keys        map[string][]repository.ListSSHKeysByUserIDRow
	updateCalls []repository.UpdateUserAuthSettingsParams
}

func newFakeAuthAPIStore(users ...repository.GetUserProfileRow) *fakeAuthAPIStore {
	store := &fakeAuthAPIStore{
		profiles: make(map[string]*repository.GetUserProfileRow),
		keys:     make(map[string][]repository.ListSSHKeysByUserIDRow),
	}
	for _, user := range users {
		profile := user
		store.profiles[user.SshIdentifier] = &profile
	}
	return store
}

func (s *fakeAuthAPIStore) GetUserProfile(_ context.Context, sshIdentifier string) (repository.GetUserProfileRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	profile, ok := s.profiles[sshIdentifier]
	if !ok {
		return repository.GetUserProfileRow{}, pgx.ErrNoRows
	}
	return *profile, nil
}

func (s *fakeAuthAPIStore) GetVerifiedUserBySSHIdentifier(_ context.Context, sshIdentifier string) (repository.GetVerifiedUserBySSHIdentifierRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	profile, ok := s.profiles[sshIdentifier]
	if !ok {
		return repository.GetVerifiedUserBySSHIdentifierRow{}, pgx.ErrNoRows
	}
	return repository.GetVerifiedUserBySSHIdentifierRow{
		ID:                     profile.ID,
		SshIdentifier:          profile.SshIdentifier,
		RequirePassword:        profile.RequirePassword,
		ForwardingPasswordHash: profile.ForwardingPasswordHash,
	}, nil
}

func (s *fakeAuthAPIStore) ListSSHKeysByUserID(_ context.Context, userID string) ([]repository.ListSSHKeysByUserIDRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := append([]repository.ListSSHKeysByUserIDRow(nil), s.keys[userID]...)
	return keys, nil
}

func (s *fakeAuthAPIStore) CountSSHKeysByUserID(_ context.Context, userID string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(len(s.keys[userID])), nil
}

func (s *fakeAuthAPIStore) CreateSSHKey(_ context.Context, arg repository.CreateSSHKeyParams) (repository.CreateSSHKeyRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range s.keys[arg.UserID] {
		if key.Fingerprint == arg.Fingerprint {
			return repository.CreateSSHKeyRow{}, &pgconn.PgError{Code: pgUniqueViolation}
		}
	}
	created := repository.ListSSHKeysByUserIDRow{
		ID:          arg.ID,
		Name:        arg.Name,
		PublicKey:   arg.PublicKey,
		Fingerprint: arg.Fingerprint,
		CreatedAt:   pgtype.Timestamp{Time: time.Now().UTC(), Valid: true},
	}
	s.keys[arg.UserID] = append(s.keys[arg.UserID], created)
	return repository.CreateSSHKeyRow{
		ID:          created.ID,
		Name:        created.Name,
		PublicKey:   created.PublicKey,
		Fingerprint: created.Fingerprint,
		CreatedAt:   created.CreatedAt,
	}, nil
}

func (s *fakeAuthAPIStore) DeleteSSHKey(_ context.Context, arg repository.DeleteSSHKeyParams) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := s.keys[arg.UserID]
	for i, key := range keys {
		if key.ID == arg.ID {
			s.keys[arg.UserID] = append(keys[:i], keys[i+1:]...)
			return 1, nil
		}
	}
	return 0, nil
}

func (s *fakeAuthAPIStore) UpdateUserAuthSettings(_ context.Context, arg repository.UpdateUserAuthSettingsParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, profile := range s.profiles {
		if profile.ID == arg.ID {
			profile.RequirePassword = arg.RequirePassword
			profile.ForwardingPasswordHash = arg.ForwardingPasswordHash
			s.updateCalls = append(s.updateCalls, arg)
			return nil
		}
	}
	return pgx.ErrNoRows
}

func testProfile() repository.GetUserProfileRow {
	return repository.GetUserProfileRow{
		ID:            "user-1",
		Name:          "Tester",
		Email:         "tester@example.com",
		SshIdentifier: "sub-1",
	}
}

func startAuthAPI(t *testing.T, store authStore) (*Server, string, func()) {
	t.Helper()
	srv := newAuthTestServer(t, store)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close reserved listener: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.StartAPI(ctx, addr)
	}()
	waitForListener(t, addr)
	return srv, "http://" + addr, func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("StartAPI returned error: %v", err)
		}
	}
}

func authSessionToken(t *testing.T, srv *Server, subject string) string {
	t.Helper()
	token, err := srv.signSessionToken(subject, "tester@example.com")
	if err != nil {
		t.Fatalf("sign session token: %v", err)
	}
	return token
}

func doAuthRequest(t *testing.T, baseURL, method, path, token, origin, body string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	payload, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, payload
}

type authMeTestResponse struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Email           string `json:"email"`
	SSHIdentifier   string `json:"sshIdentifier"`
	RequirePassword bool   `json:"requirePassword"`
	HasPassword     bool   `json:"hasPassword"`
	SSHKeys         []struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		PublicKey   string `json:"publicKey"`
		Fingerprint string `json:"fingerprint"`
		CreatedAt   string `json:"createdAt"`
	} `json:"sshKeys"`
	Limits struct {
		MaxSlugs int `json:"maxSlugs"`
		MaxPorts int `json:"maxPorts"`
	} `json:"limits"`
}

func decodeAuthMe(t *testing.T, payload []byte) authMeTestResponse {
	t.Helper()
	var decoded authMeTestResponse
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("decode body %q: %v", payload, err)
	}
	return decoded
}

func testAuthorizedKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatalf("build public key: %v", err)
	}
	return key, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func TestAuthEndpointsRequireAuth(t *testing.T) {
	store := newFakeAuthAPIStore(testProfile())
	_, baseURL, stop := startAuthAPI(t, store)
	defer stop()

	endpoints := []struct{ method, path, body string }{
		{http.MethodGet, "/api/auth/me", ""},
		{http.MethodPut, "/api/auth/settings", `{"requirePassword":false}`},
		{http.MethodPost, "/api/auth/ssh-keys", `{"publicKey":"x"}`},
		{http.MethodDelete, "/api/auth/ssh-keys/key-1", ""},
	}
	for _, ep := range endpoints {
		status, payload := doAuthRequestNoBody(t, baseURL, ep.method, ep.path, ep.body)
		if status != http.StatusUnauthorized {
			t.Errorf("%s %s status = %d, want %d", ep.method, ep.path, status, http.StatusUnauthorized)
		}
		if !strings.Contains(string(payload), errInvalidToken) {
			t.Errorf("%s %s body = %q, want error %q", ep.method, ep.path, payload, errInvalidToken)
		}
	}
}

func doAuthRequestNoBody(t *testing.T, baseURL, method, path, body string) (int, []byte) {
	t.Helper()
	resp, payload := doAuthRequest(t, baseURL, method, path, "", "", body)
	return resp.StatusCode, payload
}

func TestAuthMeEndpoint(t *testing.T) {
	profile := testProfile()
	profile.RequirePassword = true
	profile.ForwardingPasswordHash = "hash"
	store := newFakeAuthAPIStore(profile)
	store.keys[profile.ID] = []repository.ListSSHKeysByUserIDRow{
		{
			ID:          "key-1",
			Name:        "laptop",
			PublicKey:   "ssh-ed25519 AAAA",
			Fingerprint: "SHA256:abc",
			CreatedAt:   pgtype.Timestamp{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Valid: true},
		},
	}
	srv, baseURL, stop := startAuthAPI(t, store)
	defer stop()

	resp, payload := doAuthRequest(t, baseURL, http.MethodGet, "/api/auth/me", authSessionToken(t, srv, profile.SshIdentifier), "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusOK, payload)
	}
	decoded := decodeAuthMe(t, payload)
	if decoded.ID != profile.ID || decoded.Name != profile.Name || decoded.Email != profile.Email {
		t.Errorf("profile = %+v, want identity %+v", decoded, profile)
	}
	if decoded.SSHIdentifier != profile.SshIdentifier {
		t.Errorf("sshIdentifier = %q, want %q", decoded.SSHIdentifier, profile.SshIdentifier)
	}
	if !decoded.RequirePassword || !decoded.HasPassword {
		t.Errorf("requirePassword = %t, hasPassword = %t, want true/true", decoded.RequirePassword, decoded.HasPassword)
	}
	if decoded.Limits.MaxSlugs != 3 || decoded.Limits.MaxPorts != 3 {
		t.Errorf("limits = %+v, want 3/3", decoded.Limits)
	}
	if len(decoded.SSHKeys) != 1 {
		t.Fatalf("sshKeys = %+v, want one key", decoded.SSHKeys)
	}
	key := decoded.SSHKeys[0]
	if key.ID != "key-1" || key.Name != "laptop" || key.PublicKey != "ssh-ed25519 AAAA" || key.Fingerprint != "SHA256:abc" {
		t.Errorf("key = %+v, want stored key", key)
	}
	if key.CreatedAt == "" {
		t.Error("createdAt is empty")
	}

	emptyStore := newFakeAuthAPIStore(testProfile())
	emptySrv, emptyURL, emptyStop := startAuthAPI(t, emptyStore)
	defer emptyStop()
	resp, payload = doAuthRequest(t, emptyURL, http.MethodGet, "/api/auth/me", authSessionToken(t, emptySrv, "sub-1"), "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("empty status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if !strings.Contains(string(payload), `"sshKeys":[]`) {
		t.Errorf("body = %s, want empty sshKeys array", payload)
	}
}

func TestAuthSettingsEndpoint(t *testing.T) {
	profile := testProfile()
	store := newFakeAuthAPIStore(profile)
	srv, baseURL, stop := startAuthAPI(t, store)
	defer stop()
	token := authSessionToken(t, srv, profile.SshIdentifier)

	t.Run("set password and require password", func(t *testing.T) {
		resp, payload := doAuthRequest(t, baseURL, http.MethodPut, "/api/auth/settings", token, "", `{"requirePassword":true,"password":"password123"}`)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusOK, payload)
		}
		decoded := decodeAuthMe(t, payload)
		if !decoded.RequirePassword || !decoded.HasPassword {
			t.Errorf("requirePassword = %t, hasPassword = %t, want true/true", decoded.RequirePassword, decoded.HasPassword)
		}
		stored := store.profiles[profile.SshIdentifier]
		if bcrypt.CompareHashAndPassword([]byte(stored.ForwardingPasswordHash), []byte("password123")) != nil {
			t.Error("stored password hash does not match password")
		}
	})

	t.Run("require password without hash is rejected", func(t *testing.T) {
		freshStore := newFakeAuthAPIStore(testProfile())
		freshSrv, freshURL, freshStop := startAuthAPI(t, freshStore)
		defer freshStop()
		resp, payload := doAuthRequest(t, freshURL, http.MethodPut, "/api/auth/settings", authSessionToken(t, freshSrv, "sub-1"), "",
			`{"requirePassword":true}`)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusBadRequest, payload)
		}
		var decoded map[string]string
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if decoded["error"] != errPasswordRequired {
			t.Errorf("error = %q, want %q", decoded["error"], errPasswordRequired)
		}
		if len(freshStore.updateCalls) != 0 {
			t.Errorf("update calls = %d, want 0", len(freshStore.updateCalls))
		}
	})

	t.Run("clear password while required is rejected", func(t *testing.T) {
		resp, payload := doAuthRequest(t, baseURL, http.MethodPut, "/api/auth/settings", token, "", `{"password":""}`)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusBadRequest, payload)
		}
		var decoded map[string]string
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if decoded["error"] != errPasswordRequired {
			t.Errorf("error = %q, want %q", decoded["error"], errPasswordRequired)
		}
	})

	t.Run("disable and clear password", func(t *testing.T) {
		resp, payload := doAuthRequest(t, baseURL, http.MethodPut, "/api/auth/settings", token, "", `{"requirePassword":false,"password":""}`)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusOK, payload)
		}
		decoded := decodeAuthMe(t, payload)
		if decoded.RequirePassword || decoded.HasPassword {
			t.Errorf("requirePassword = %t, hasPassword = %t, want false/false", decoded.RequirePassword, decoded.HasPassword)
		}
	})

	t.Run("password length validation", func(t *testing.T) {
		for _, password := range []string{"short", strings.Repeat("a", 73)} {
			body, _ := json.Marshal(map[string]string{"password": password})
			resp, payload := doAuthRequest(t, baseURL, http.MethodPut, "/api/auth/settings", token, "", string(body))
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("password length %d: status = %d, want %d: %s", len(password), resp.StatusCode, http.StatusBadRequest, payload)
			}
		}
	})

	t.Run("cross-origin rejected", func(t *testing.T) {
		resp, payload := doAuthRequest(t, baseURL, http.MethodPut, "/api/auth/settings", token, "https://evil.example.com", `{"requirePassword":true}`)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusForbidden, payload)
		}
		var decoded map[string]string
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if decoded["error"] != errCrossOrigin {
			t.Errorf("error = %q, want %q", decoded["error"], errCrossOrigin)
		}
	})

	t.Run("invalid body rejected", func(t *testing.T) {
		resp, payload := doAuthRequest(t, baseURL, http.MethodPut, "/api/auth/settings", token, "", "not-json")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusBadRequest, payload)
		}
	})
}

func TestSSHKeyEndpoints(t *testing.T) {
	profile := testProfile()
	store := newFakeAuthAPIStore(profile)
	srv, baseURL, stop := startAuthAPI(t, store)
	defer stop()
	token := authSessionToken(t, srv, profile.SshIdentifier)
	key, authorizedKey := testAuthorizedKey(t)

	t.Run("add key with defaults", func(t *testing.T) {
		body, _ := json.Marshal(map[string]string{"publicKey": authorizedKey + " comment"})
		resp, payload := doAuthRequest(t, baseURL, http.MethodPost, "/api/auth/ssh-keys", token, "", string(body))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusCreated, payload)
		}
		var created sshKeyPayload
		if err := json.Unmarshal(payload, &created); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if created.ID == "" {
			t.Error("id is empty")
		}
		if created.Name != defaultSSHKeyName {
			t.Errorf("name = %q, want %q", created.Name, defaultSSHKeyName)
		}
		if created.PublicKey != authorizedKey {
			t.Errorf("publicKey = %q, want %q", created.PublicKey, authorizedKey)
		}
		if created.Fingerprint != ssh.FingerprintSHA256(key) {
			t.Errorf("fingerprint = %q, want %q", created.Fingerprint, ssh.FingerprintSHA256(key))
		}
		if created.CreatedAt.IsZero() {
			t.Error("createdAt is zero")
		}

		resp, payload = doAuthRequest(t, baseURL, http.MethodGet, "/api/auth/me", token, "", "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("me status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		decoded := decodeAuthMe(t, payload)
		if len(decoded.SSHKeys) != 1 || decoded.SSHKeys[0].ID != created.ID {
			t.Errorf("me sshKeys = %+v, want created key", decoded.SSHKeys)
		}
	})

	t.Run("duplicate fingerprint rejected", func(t *testing.T) {
		body, _ := json.Marshal(map[string]string{"name": "other", "publicKey": authorizedKey})
		resp, payload := doAuthRequest(t, baseURL, http.MethodPost, "/api/auth/ssh-keys", token, "", string(body))
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusConflict, payload)
		}
	})

	t.Run("invalid public key rejected", func(t *testing.T) {
		resp, payload := doAuthRequest(t, baseURL, http.MethodPost, "/api/auth/ssh-keys", token, "", `{"publicKey":"not-a-key"}`)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusBadRequest, payload)
		}
	})

	t.Run("name trimmed and truncated", func(t *testing.T) {
		_, authorizedKey2 := testAuthorizedKey(t)
		longName := "  " + strings.Repeat("n", 120) + "  "
		body, _ := json.Marshal(map[string]string{"name": longName, "publicKey": authorizedKey2})
		resp, payload := doAuthRequest(t, baseURL, http.MethodPost, "/api/auth/ssh-keys", token, "", string(body))
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusCreated, payload)
		}
		var created sshKeyPayload
		if err := json.Unmarshal(payload, &created); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if len(created.Name) != maxSSHKeyNameLength {
			t.Errorf("name length = %d, want %d", len(created.Name), maxSSHKeyNameLength)
		}
	})

	t.Run("delete key", func(t *testing.T) {
		keys := store.keys[profile.ID]
		if len(keys) == 0 {
			t.Fatal("expected stored keys")
		}
		keyID := keys[0].ID
		resp, payload := doAuthRequest(t, baseURL, http.MethodDelete, "/api/auth/ssh-keys/"+keyID, token, "", "")
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusNoContent, payload)
		}
		if _, ok := findStoredKey(store.keys[profile.ID], keyID); ok {
			t.Error("key was not deleted")
		}
		resp, payload = doAuthRequest(t, baseURL, http.MethodDelete, "/api/auth/ssh-keys/"+keyID, token, "", "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("missing status = %d, want %d: %s", resp.StatusCode, http.StatusNotFound, payload)
		}
	})

	t.Run("cannot delete another users key", func(t *testing.T) {
		otherStore := newFakeAuthAPIStore(testProfile(), repository.GetUserProfileRow{
			ID: "user-2", Name: "Other", Email: "other@example.com", SshIdentifier: "sub-2",
		})
		otherStore.keys["user-1"] = []repository.ListSSHKeysByUserIDRow{{ID: "owned-key", Name: "owned", PublicKey: "pk", Fingerprint: "fp"}}
		otherSrv, otherURL, otherStop := startAuthAPI(t, otherStore)
		defer otherStop()
		resp, payload := doAuthRequest(t, otherURL, http.MethodDelete, "/api/auth/ssh-keys/owned-key", authSessionToken(t, otherSrv, "sub-2"), "", "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusNotFound, payload)
		}
		if len(otherStore.keys["user-1"]) != 1 {
			t.Error("other user key was deleted")
		}
	})

	t.Run("cross-origin rejected", func(t *testing.T) {
		for _, req := range []struct{ method, path, body string }{
			{http.MethodPost, "/api/auth/ssh-keys", `{"publicKey":"not-a-key"}`},
			{http.MethodDelete, "/api/auth/ssh-keys/key-1", ""},
		} {
			resp, payload := doAuthRequest(t, baseURL, req.method, req.path, token, "https://evil.example.com", req.body)
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s status = %d, want %d: %s", req.method, resp.StatusCode, http.StatusForbidden, payload)
			}
			var decoded map[string]string
			if err := json.Unmarshal(payload, &decoded); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if decoded["error"] != errCrossOrigin {
				t.Errorf("%s error = %q, want %q", req.method, decoded["error"], errCrossOrigin)
			}
		}
	})

	t.Run("maximum keys rejected", func(t *testing.T) {
		maxStore := newFakeAuthAPIStore(testProfile())
		for i := 0; i < maxSSHKeysPerUser; i++ {
			maxStore.keys["user-1"] = append(maxStore.keys["user-1"], repository.ListSSHKeysByUserIDRow{
				ID:          "key-" + string(rune('a'+i)),
				Fingerprint: "SHA256:filled-" + string(rune('a'+i)),
			})
		}
		maxSrv, maxURL, maxStop := startAuthAPI(t, maxStore)
		defer maxStop()
		body, _ := json.Marshal(map[string]string{"publicKey": authorizedKey})
		resp, payload := doAuthRequest(t, maxURL, http.MethodPost, "/api/auth/ssh-keys", authSessionToken(t, maxSrv, "sub-1"), "", string(body))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d: %s", resp.StatusCode, http.StatusBadRequest, payload)
		}
	})
}

func findStoredKey(keys []repository.ListSSHKeysByUserIDRow, id string) (repository.ListSSHKeysByUserIDRow, bool) {
	for _, key := range keys {
		if key.ID == id {
			return key, true
		}
	}
	return repository.ListSSHKeysByUserIDRow{}, false
}
