package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"git.fossy.my.id/bagas/tunnel-please-controller/internal/db/sqlc/repository"
	proto "git.fossy.my.id/bagas/tunnel-please-grpc/gen"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

func testSSHKey(t *testing.T) (ssh.PublicKey, []byte) {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatalf("build public key: %v", err)
	}
	return key, key.Marshal()
}

func TestCheckPasswordContract(t *testing.T) {
	validHash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	tests := []struct {
		name           string
		store          fakeAuthStore
		password       string
		wantResponse   proto.AuthorizationResponse
		wantUser       string
		wantRequire    bool
		wantHasSSHKeys bool
		wantErr        bool
	}{
		{
			name:         "missing user is unauthorized with flags",
			store:        fakeAuthStore{err: pgx.ErrNoRows},
			password:     "correct-password",
			wantResponse: proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
		},
		{
			name:           "matching password is authorized",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true, passwordHash: string(validHash)},
			password:       "correct-password",
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_AUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: false,
		},
		{
			name:           "wrong password is unauthorized with flags",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true, passwordHash: string(validHash)},
			password:       "wrong-password",
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: false,
		},
		{
			name:           "empty password hash is unauthorized",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true, passwordHash: ""},
			password:       "correct-password",
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: false,
		},
		{
			name:           "ssh key account rejects password",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true, passwordHash: string(validHash), keyCount: 1},
			password:       "correct-password",
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: true,
		},
		{
			name:    "database error returns error",
			store:   fakeAuthStore{err: errors.New("connection refused")},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := New(tt.store, nil, fakeConfig{})
			response, err := srv.CheckPassword(context.Background(), &proto.PasswordCheckRequest{
				Username: "sub-1",
				Password: tt.password,
			})
			if tt.wantErr != (err != nil) {
				t.Fatalf("CheckPassword() error = %v, wantErr %t", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if response.GetResponse() != tt.wantResponse {
				t.Errorf("response = %v, want %v", response.GetResponse(), tt.wantResponse)
			}
			if response.GetUser() != tt.wantUser {
				t.Errorf("user = %q, want %q", response.GetUser(), tt.wantUser)
			}
			if response.GetRequirePassword() != tt.wantRequire {
				t.Errorf("require_password = %t, want %t", response.GetRequirePassword(), tt.wantRequire)
			}
			if response.GetHasSshKeys() != tt.wantHasSSHKeys {
				t.Errorf("has_ssh_keys = %t, want %t", response.GetHasSshKeys(), tt.wantHasSSHKeys)
			}
		})
	}
}

func TestCheckPublicKeyContract(t *testing.T) {
	key, wire := testSSHKey(t)
	_, otherWire := testSSHKey(t)
	keys := []repository.ListSSHKeysByUserIDRow{
		{ID: "key-1", Name: "laptop", Fingerprint: ssh.FingerprintSHA256(key)},
	}
	tests := []struct {
		name           string
		store          fakeAuthStore
		publicKey      []byte
		wantResponse   proto.AuthorizationResponse
		wantUser       string
		wantRequire    bool
		wantHasSSHKeys bool
		wantErr        bool
	}{
		{
			name:         "missing user is unauthorized",
			store:        fakeAuthStore{err: pgx.ErrNoRows},
			publicKey:    wire,
			wantResponse: proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
		},
		{
			name:           "matching fingerprint is authorized",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true, keyCount: 1, keys: keys},
			publicKey:      wire,
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_AUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: true,
		},
		{
			name:           "different key is unauthorized with flags",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true, keyCount: 1, keys: keys},
			publicKey:      otherWire,
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: true,
		},
		{
			name:           "invalid wire key is unauthorized",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true, keyCount: 1, keys: keys},
			publicKey:      []byte("not-a-key"),
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: true,
		},
		{
			name:           "user without keys is unauthorized",
			store:          fakeAuthStore{identifier: "sub-1", requirePassword: true},
			publicKey:      wire,
			wantResponse:   proto.AuthorizationResponse_MESSAGE_TYPE_UNAUTHORIZED,
			wantUser:       "sub-1",
			wantRequire:    true,
			wantHasSSHKeys: false,
		},
		{
			name:    "database error returns error",
			store:   fakeAuthStore{err: errors.New("connection refused")},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := New(tt.store, nil, fakeConfig{})
			response, err := srv.CheckPublicKey(context.Background(), &proto.PublicKeyCheckRequest{
				Username:  "sub-1",
				PublicKey: tt.publicKey,
			})
			if tt.wantErr != (err != nil) {
				t.Fatalf("CheckPublicKey() error = %v, wantErr %t", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if response.GetResponse() != tt.wantResponse {
				t.Errorf("response = %v, want %v", response.GetResponse(), tt.wantResponse)
			}
			if response.GetUser() != tt.wantUser {
				t.Errorf("user = %q, want %q", response.GetUser(), tt.wantUser)
			}
			if response.GetRequirePassword() != tt.wantRequire {
				t.Errorf("require_password = %t, want %t", response.GetRequirePassword(), tt.wantRequire)
			}
			if response.GetHasSshKeys() != tt.wantHasSSHKeys {
				t.Errorf("has_ssh_keys = %t, want %t", response.GetHasSshKeys(), tt.wantHasSSHKeys)
			}
		})
	}
}
