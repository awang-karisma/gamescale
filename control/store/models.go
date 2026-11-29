package store

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

type User struct {
	ID          string    `json:"id"`
	GoogleSub   string    `json:"googleSub"`
	Email       string    `json:"email"`
	DisplayName string    `json:"displayName"`
	Role        string    `json:"role"`   // "player", "admin"
	Status      string    `json:"status"` // "pending", "active", "blocked"
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type TailscaleConfig struct {
	ID                   int       `json:"id"`
	Tailnet              string    `json:"tailnet"`
	ClientOAuthID        string    `json:"clientOauthId"`
	ClientOAuthSecretEnc []byte    `json:"-"`
	AdminOAuthID         string    `json:"adminOauthId"`
	AdminOAuthSecretEnc  []byte    `json:"-"`
	ClientOAuthSecret    string    `json:"clientOauthSecret,omitempty"`
	AdminOAuthSecret     string    `json:"adminOauthSecret,omitempty"`
	UpdatedBy            string    `json:"updatedBy"`
	UpdatedAt            time.Time `json:"updatedAt"`
}

type ClientDevice struct {
	ID                string     `json:"id"`
	UserID            string     `json:"userId"`
	Name              string     `json:"name"`
	TailscaleDeviceID string     `json:"tailscaleDeviceId"`
	StableID          string     `json:"stableId"`
	NodeKey           string     `json:"nodeKey"`
	NodeID            int64      `json:"nodeId"`
	Status            string     `json:"status"` // "pending", "approved", "revoked"
	ApprovedBy        *string    `json:"approvedBy,omitempty"`
	ApprovedAt        *time.Time `json:"approvedAt,omitempty"`
	LastSeenAt        *time.Time `json:"lastSeenAt,omitempty"`
	CreatedAt         time.Time  `json:"createdAt"`
}

type Enrollment struct {
	ID                string    `json:"id"`
	UserID            string    `json:"userId"`
	ExpectedHostname  string    `json:"expectedHostname"`
	TailscaleKeyID    string    `json:"tailscaleKeyId"`
	TailscaleDeviceID string    `json:"tailscaleDeviceId"`
	NodeKey           string    `json:"nodeKey"`
	StableID          string    `json:"stableId"`
	Status            string    `json:"status"` // "key_issued", "claimed", "approved", "expired", "rejected"
	ExpiresAt         time.Time `json:"expiresAt"`
	CreatedAt         time.Time `json:"createdAt"`
}

type GameServer struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Hostname          string    `json:"hostname"`
	TailscaleDeviceID string    `json:"tailscaleDeviceId"`
	StableID          string    `json:"stableId"`
	Region            string    `json:"region"`
	ForwardsJSON      string    `json:"forwardsJson"`
	ServiceTokenHash  string    `json:"-"`
	Status            string    `json:"status"` // "provisioning", "active", "disabled"
	CreatedBy         string    `json:"createdBy"`
	CreatedAt         time.Time `json:"createdAt"`
}

func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
