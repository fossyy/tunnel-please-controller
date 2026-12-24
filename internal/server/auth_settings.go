package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"git.fossy.my.id/bagas/tunnel-please-controller/internal/db/sqlc/repository"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

const (
	maxSSHKeysPerUser   = 10
	minPasswordBytes    = 8
	maxPasswordBytes    = 72
	defaultSSHKeyName   = "SSH key"
	maxSSHKeyNameLength = 100
	defaultMaxSlugs     = 3
	defaultMaxPorts     = 3

	pgUniqueViolation = "23505"

	errPasswordRequired = "password required when require password is enabled"
	errPasswordLength   = "password must be between 8 and 72 bytes"
	errInvalidPublicKey = "invalid public key"
	errSSHKeyLimit      = "maximum number of ssh keys reached"
	errSSHKeyExists     = "ssh key already exists"
	errSSHKeyNotFound   = "ssh key not found"
	errProfileFailed    = "failed to load user profile"
	errSettingsFailed   = "failed to update settings"
	errSSHKeysFailed    = "failed to load ssh keys"
	errSSHKeyCreate     = "failed to create ssh key"
	errSSHKeyDelete     = "failed to delete ssh key"
)

type sshKeyPayload struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	PublicKey   string    `json:"publicKey"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"createdAt"`
}

type authLimitsPayload struct {
	MaxSlugs int `json:"maxSlugs"`
	MaxPorts int `json:"maxPorts"`
}

type authMePayload struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Email           string            `json:"email"`
	SSHIdentifier   string            `json:"sshIdentifier"`
	RequirePassword bool              `json:"requirePassword"`
	HasPassword     bool              `json:"hasPassword"`
	SSHKeys         []sshKeyPayload   `json:"sshKeys"`
	Limits          authLimitsPayload `json:"limits"`
}

func writeJSON(writer http.ResponseWriter, statusCode int, payload interface{}) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(statusCode)
	if err := json.NewEncoder(writer).Encode(payload); err != nil {
		log.Printf("write json response failed: %v", err)
	}
}

func (s *Server) currentUser(ctx context.Context, writer http.ResponseWriter, sshIdentifier string) (repository.GetUserProfileRow, bool) {
	profile, err := s.Database.GetUserProfile(ctx, sshIdentifier)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(writer, http.StatusUnauthorized, errInvalidToken)
			return profile, false
		}
		log.Printf("load user profile failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errProfileFailed)
		return profile, false
	}
	return profile, true
}

func (s *Server) writeAuthMe(writer http.ResponseWriter, request *http.Request, profile repository.GetUserProfileRow) {
	keys, err := s.Database.ListSSHKeysByUserID(request.Context(), profile.ID)
	if err != nil {
		log.Printf("list ssh keys failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errSSHKeysFailed)
		return
	}
	sshKeys := make([]sshKeyPayload, 0, len(keys))
	for _, key := range keys {
		sshKeys = append(sshKeys, sshKeyPayload{
			ID:          key.ID,
			Name:        key.Name,
			PublicKey:   key.PublicKey,
			Fingerprint: key.Fingerprint,
			CreatedAt:   key.CreatedAt.Time.UTC(),
		})
	}
	writeJSON(writer, http.StatusOK, authMePayload{
		ID:              profile.ID,
		Name:            profile.Name,
		Email:           profile.Email,
		SSHIdentifier:   profile.SshIdentifier,
		RequirePassword: profile.RequirePassword,
		HasPassword:     profile.ForwardingPasswordHash != "",
		SSHKeys:         sshKeys,
		Limits: authLimitsPayload{
			MaxSlugs: defaultMaxSlugs,
			MaxPorts: defaultMaxPorts,
		},
	})
}

func (s *Server) handleAuthMe(writer http.ResponseWriter, request *http.Request, sshIdentifier string) {
	profile, ok := s.currentUser(request.Context(), writer, sshIdentifier)
	if !ok {
		return
	}
	s.writeAuthMe(writer, request, profile)
}

func (s *Server) handleAuthSettings(writer http.ResponseWriter, request *http.Request, sshIdentifier string) {
	if !s.sameOrigin(request) {
		writeError(writer, http.StatusForbidden, errCrossOrigin)
		return
	}
	profile, ok := s.currentUser(request.Context(), writer, sshIdentifier)
	if !ok {
		return
	}
	var body *struct {
		RequirePassword *bool   `json:"requirePassword"`
		Password        *string `json:"password"`
	}
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil || body == nil {
		writeError(writer, http.StatusBadRequest, errRequestBody)
		return
	}
	requirePassword := profile.RequirePassword
	if body.RequirePassword != nil {
		requirePassword = *body.RequirePassword
	}
	passwordHash := profile.ForwardingPasswordHash
	if body.Password != nil {
		password := *body.Password
		if password == "" {
			passwordHash = ""
		} else {
			if len(password) < minPasswordBytes || len(password) > maxPasswordBytes {
				writeError(writer, http.StatusBadRequest, errPasswordLength)
				return
			}
			hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			if err != nil {
				log.Printf("hash forwarding password failed: %v", err)
				writeError(writer, http.StatusInternalServerError, errSettingsFailed)
				return
			}
			passwordHash = string(hashed)
		}
	}
	if requirePassword && passwordHash == "" {
		writeError(writer, http.StatusBadRequest, errPasswordRequired)
		return
	}
	err := s.Database.UpdateUserAuthSettings(request.Context(), repository.UpdateUserAuthSettingsParams{
		ID:                     profile.ID,
		RequirePassword:        requirePassword,
		ForwardingPasswordHash: passwordHash,
	})
	if err != nil {
		log.Printf("update user auth settings failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errSettingsFailed)
		return
	}
	profile.RequirePassword = requirePassword
	profile.ForwardingPasswordHash = passwordHash
	s.writeAuthMe(writer, request, profile)
}

func (s *Server) handleCreateSSHKey(writer http.ResponseWriter, request *http.Request, sshIdentifier string) {
	if !s.sameOrigin(request) {
		writeError(writer, http.StatusForbidden, errCrossOrigin)
		return
	}
	profile, ok := s.currentUser(request.Context(), writer, sshIdentifier)
	if !ok {
		return
	}
	var body struct {
		Name      string `json:"name"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
		writeError(writer, http.StatusBadRequest, errRequestBody)
		return
	}
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
	if err != nil {
		writeError(writer, http.StatusBadRequest, errInvalidPublicKey)
		return
	}
	canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey)))
	fingerprint := ssh.FingerprintSHA256(publicKey)
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = defaultSSHKeyName
	}
	if runes := []rune(name); len(runes) > maxSSHKeyNameLength {
		name = string(runes[:maxSSHKeyNameLength])
	}
	existingKeys, err := s.Database.ListSSHKeysByUserID(request.Context(), profile.ID)
	if err != nil {
		log.Printf("list ssh keys failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errSSHKeyCreate)
		return
	}
	for _, existing := range existingKeys {
		if existing.Fingerprint == fingerprint {
			writeError(writer, http.StatusConflict, errSSHKeyExists)
			return
		}
	}
	count, err := s.Database.CountSSHKeysByUserID(request.Context(), profile.ID)
	if err != nil {
		log.Printf("count ssh keys failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errSSHKeyCreate)
		return
	}
	if count >= maxSSHKeysPerUser {
		writeError(writer, http.StatusBadRequest, errSSHKeyLimit)
		return
	}
	keyID, err := randomValue()
	if err != nil {
		log.Printf("generate ssh key id failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errSSHKeyCreate)
		return
	}
	created, err := s.Database.CreateSSHKey(request.Context(), repository.CreateSSHKeyParams{
		ID:          keyID,
		UserID:      profile.ID,
		Name:        name,
		PublicKey:   canonical,
		Fingerprint: fingerprint,
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation {
			writeError(writer, http.StatusConflict, errSSHKeyExists)
			return
		}
		log.Printf("create ssh key failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errSSHKeyCreate)
		return
	}
	writeJSON(writer, http.StatusCreated, sshKeyPayload{
		ID:          created.ID,
		Name:        created.Name,
		PublicKey:   created.PublicKey,
		Fingerprint: created.Fingerprint,
		CreatedAt:   created.CreatedAt.Time.UTC(),
	})
}

func (s *Server) handleDeleteSSHKey(writer http.ResponseWriter, request *http.Request, sshIdentifier string) {
	if !s.sameOrigin(request) {
		writeError(writer, http.StatusForbidden, errCrossOrigin)
		return
	}
	profile, ok := s.currentUser(request.Context(), writer, sshIdentifier)
	if !ok {
		return
	}
	deleted, err := s.Database.DeleteSSHKey(request.Context(), repository.DeleteSSHKeyParams{
		ID:     request.PathValue("id"),
		UserID: profile.ID,
	})
	if err != nil {
		log.Printf("delete ssh key failed: %v", err)
		writeError(writer, http.StatusInternalServerError, errSSHKeyDelete)
		return
	}
	if deleted == 0 {
		writeError(writer, http.StatusNotFound, errSSHKeyNotFound)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}
