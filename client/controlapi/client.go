package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type EnrollmentResp struct {
	EnrollmentID string    `json:"enrollmentId"`
	Hostname     string    `json:"hostname"`
	AuthKey      string    `json:"authKey"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

type ClaimResp struct {
	Status   string `json:"status"`
	DeviceID string `json:"deviceId"`
}

type EnrollmentStatus struct {
	Status string `json:"status"`
}

type ServerInfo struct {
	Name     string   `json:"name"`
	Hostname string   `json:"hostname"`
	Region   string   `json:"region"`
	Forwards []string `json:"forwards"`
}

type TokenResp struct {
	AccessToken string   `json:"accessToken"`
	User        UserInfo `json:"user"`
}

type UserInfo struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role"`
	Status      string `json:"status"`
}

type ControlClient struct {
	baseURL string
	mu      sync.RWMutex
	token   string
	http    *http.Client
}

func New(baseURL, token string) *ControlClient {
	baseURL = strings.TrimRight(baseURL, "/")
	return &ControlClient{
		baseURL: baseURL,
		token:   token,
		http:    &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *ControlClient) SetToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = token
}

func (c *ControlClient) getToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token
}

func (c *ControlClient) do(ctx context.Context, method, path string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	token := c.getToken()
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("control api request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(respBytes, &errObj) == nil && errObj.Message != "" {
			return fmt.Errorf("control api error (%d: %s): %s", resp.StatusCode, errObj.Error, errObj.Message)
		}
		return fmt.Errorf("control api status %d: %s", resp.StatusCode, string(respBytes))
	}

	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *ControlClient) CreateEnrollment(ctx context.Context, name string) (*EnrollmentResp, error) {
	var resp EnrollmentResp
	body := map[string]string{"name": name}
	if err := c.do(ctx, "POST", "/api/v1/enrollments", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *ControlClient) ClaimEnrollment(ctx context.Context, id, nodeKey, stableID string) (*ClaimResp, error) {
	var resp ClaimResp
	body := map[string]string{
		"nodeKey":  nodeKey,
		"stableId": stableID,
	}
	if err := c.do(ctx, "POST", "/api/v1/enrollments/"+id+"/claim", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *ControlClient) GetEnrollment(ctx context.Context, id string) (*EnrollmentStatus, error) {
	var resp EnrollmentStatus
	if err := c.do(ctx, "GET", "/api/v1/enrollments/"+id, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *ControlClient) ListServers(ctx context.Context) ([]ServerInfo, error) {
	var resp struct {
		Servers []ServerInfo `json:"servers"`
	}
	if err := c.do(ctx, "GET", "/api/v1/servers", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Servers, nil
}

func (c *ControlClient) ExchangeCode(ctx context.Context, code string) (*TokenResp, error) {
	var resp TokenResp
	body := map[string]string{"code": code}
	if err := c.do(ctx, "POST", "/auth/token", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *ControlClient) GetMe(ctx context.Context) (*UserInfo, error) {
	var resp struct {
		User UserInfo `json:"user"`
	}
	if err := c.do(ctx, "GET", "/api/v1/me", nil, &resp); err != nil {
		return nil, err
	}
	if resp.User.ID == "" {
		return nil, errors.New("empty user returned")
	}
	return &resp.User, nil
}
