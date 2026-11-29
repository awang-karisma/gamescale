package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type DeviceLookup struct {
	Allowed      bool   `json:"allowed"`
	UserID       string `json:"userId"`
	Email        string `json:"email"`
	DisplayName  string `json:"displayName"`
	Role         string `json:"role"`
	DeviceStatus string `json:"deviceStatus"`
	UserStatus   string `json:"userStatus"`
}

type ServerClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func New(baseURL, token string) *ServerClient {
	baseURL = strings.TrimRight(baseURL, "/")
	return &ServerClient{
		baseURL: baseURL,
		token:   token,
		http:    &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *ServerClient) Register(ctx context.Context, serverID, nodeKey, stableID string) error {
	body := map[string]string{
		"nodeKey":  nodeKey,
		"stableId": stableID,
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/api/v1/internal/servers/%s/register", c.baseURL, serverID)
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("register server: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("register server status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func (c *ServerClient) LookupDevice(ctx context.Context, stableID string) (*DeviceLookup, error) {
	endpoint := fmt.Sprintf("%s/api/v1/internal/devices/by-stable-id/%s", c.baseURL, stableID)
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("lookup device: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &DeviceLookup{Allowed: false}, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("lookup device status %d: %s", resp.StatusCode, string(b))
	}

	var lookup DeviceLookup
	if err := json.NewDecoder(resp.Body).Decode(&lookup); err != nil {
		return nil, fmt.Errorf("decode device lookup: %w", err)
	}
	return &lookup, nil
}
