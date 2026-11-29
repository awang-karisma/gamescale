package tsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

type Device struct {
	ID         string   `json:"id"`
	NodeID     string   `json:"nodeId"`
	NodeKey    string   `json:"nodeKey"`
	Hostname   string   `json:"hostname"`
	Name       string   `json:"name"`
	Authorized bool     `json:"authorized"`
	Tags       []string `json:"tags"`
	Addresses  []string `json:"addresses"`
}

type Client struct {
	baseURL string

	mu                 sync.RWMutex
	tailnet            string
	clientOAuthID      string
	clientOAuthSecret  string
	adminOAuthID       string
	adminOAuthSecret   string
	clientHTTP         *http.Client
	adminHTTP          *http.Client
	clientTokenSource  oauth2.TokenSource
	adminTokenSource   oauth2.TokenSource
	generation         int
}

func New(baseURL string) *Client {
	if baseURL == "" {
		baseURL = "https://api.tailscale.com"
	}
	baseURL = strings.TrimRight(baseURL, "/")
	return &Client{
		baseURL: baseURL,
	}
}

func (c *Client) Configure(clientOAuthID, clientOAuthSecret, adminOAuthID, adminOAuthSecret, tailnet string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.clientOAuthID = clientOAuthID
	c.clientOAuthSecret = clientOAuthSecret
	c.adminOAuthID = adminOAuthID
	c.adminOAuthSecret = adminOAuthSecret
	c.tailnet = tailnet
	c.generation++

	tokenURL := c.baseURL + "/api/v2/oauth/token"

	clientCfg := &clientcredentials.Config{
		ClientID:     clientOAuthID,
		ClientSecret: clientOAuthSecret,
		TokenURL:     tokenURL,
		Scopes:       []string{"auth_keys", "devices:core"},
	}
	c.clientTokenSource = clientCfg.TokenSource(context.Background())
	c.clientHTTP = oauth2.NewClient(context.Background(), c.clientTokenSource)

	adminCfg := &clientcredentials.Config{
		ClientID:     adminOAuthID,
		ClientSecret: adminOAuthSecret,
		TokenURL:     tokenURL,
		Scopes:       []string{"auth_keys", "devices:core"},
	}
	c.adminTokenSource = adminCfg.TokenSource(context.Background())
	c.adminHTTP = oauth2.NewClient(context.Background(), c.adminTokenSource)
}

func (c *Client) Configured() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientHTTP != nil && c.adminHTTP != nil
}

func (c *Client) getTailnet() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.tailnet != "" {
		return c.tailnet
	}
	return "-"
}

func (c *Client) ValidateCredentials(ctx context.Context) error {
	c.mu.RLock()
	cts := c.clientTokenSource
	ats := c.adminTokenSource
	c.mu.RUnlock()

	if cts == nil || ats == nil {
		return errors.New("tailscale client not configured")
	}

	if _, err := cts.Token(); err != nil {
		return fmt.Errorf("client oauth credential validation failed: %w", err)
	}
	if _, err := ats.Token(); err != nil {
		return fmt.Errorf("admin oauth credential validation failed: %w", err)
	}
	return nil
}

type createKeyReq struct {
	Capabilities createKeyCapabilities `json:"capabilities"`
	ExpirySeconds int                  `json:"expirySeconds"`
}

type createKeyCapabilities struct {
	Devices createKeyDevices `json:"devices"`
}

type createKeyDevices struct {
	Create createKeyDeviceCreate `json:"create"`
}

type createKeyDeviceCreate struct {
	Reusable      bool     `json:"reusable"`
	Ephemeral     bool     `json:"ephemeral"`
	Preauthorized bool     `json:"preauthorized"`
	Tags          []string `json:"tags"`
}

type createKeyResp struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

func (c *Client) CreateClientKey(ctx context.Context) (keyID, authKey string, err error) {
	c.mu.RLock()
	httpClient := c.clientHTTP
	tailnet := c.getTailnet()
	c.mu.RUnlock()

	if httpClient == nil {
		return "", "", errors.New("tailscale client not configured")
	}

	reqBody := createKeyReq{
		Capabilities: createKeyCapabilities{
			Devices: createKeyDevices{
				Create: createKeyDeviceCreate{
					Reusable:      false,
					Ephemeral:     false,
					Preauthorized: false,
					Tags:          []string{"tag:gamescale-client"},
				},
			},
		},
		ExpirySeconds: 300,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return "", "", err
	}

	endpoint := fmt.Sprintf("%s/api/v2/tailnet/%s/keys", c.baseURL, url.PathEscape(tailnet))
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("tailscale create client key: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return "", "", fmt.Errorf("tailscale create client key status %d: %s", resp.StatusCode, string(respBody))
	}

	var created createKeyResp
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return "", "", fmt.Errorf("decode create key response: %w", err)
	}
	return created.ID, created.Key, nil
}

func (c *Client) CreateServerKey(ctx context.Context) (keyID, authKey string, err error) {
	c.mu.RLock()
	httpClient := c.adminHTTP
	tailnet := c.getTailnet()
	c.mu.RUnlock()

	if httpClient == nil {
		return "", "", errors.New("tailscale client not configured")
	}

	reqBody := createKeyReq{
		Capabilities: createKeyCapabilities{
			Devices: createKeyDevices{
				Create: createKeyDeviceCreate{
					Reusable:      false,
					Ephemeral:     false,
					Preauthorized: true,
					Tags:          []string{"tag:gamescale-server"},
				},
			},
		},
		ExpirySeconds: 600,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return "", "", err
	}

	endpoint := fmt.Sprintf("%s/api/v2/tailnet/%s/keys", c.baseURL, url.PathEscape(tailnet))
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("tailscale create server key: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return "", "", fmt.Errorf("tailscale create server key status %d: %s", resp.StatusCode, string(respBody))
	}

	var created createKeyResp
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return "", "", fmt.Errorf("decode create server key response: %w", err)
	}
	return created.ID, created.Key, nil
}

func (c *Client) ListDevices(ctx context.Context) ([]Device, error) {
	c.mu.RLock()
	httpClient := c.adminHTTP
	tailnet := c.getTailnet()
	c.mu.RUnlock()

	if httpClient == nil {
		return nil, errors.New("tailscale client not configured")
	}

	endpoint := fmt.Sprintf("%s/api/v2/tailnet/%s/devices?fields=default", c.baseURL, url.PathEscape(tailnet))
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tailscale list devices: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("tailscale list devices status %d: %s", resp.StatusCode, string(respBody))
	}

	var wrapper struct {
		Devices []Device `json:"devices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&wrapper); err != nil {
		return nil, fmt.Errorf("decode devices list: %w", err)
	}
	return wrapper.Devices, nil
}

func (c *Client) AuthorizeDevice(ctx context.Context, deviceID string, authorized bool) error {
	c.mu.RLock()
	httpClient := c.adminHTTP
	c.mu.RUnlock()

	if httpClient == nil {
		return errors.New("tailscale client not configured")
	}

	bodyBytes, err := json.Marshal(map[string]bool{"authorized": authorized})
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/api/v2/device/%s/authorized", c.baseURL, url.PathEscape(deviceID))
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("tailscale authorize device: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("tailscale authorize device status %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}

func (c *Client) SetDeviceName(ctx context.Context, deviceID, name string) error {
	c.mu.RLock()
	httpClient := c.adminHTTP
	c.mu.RUnlock()

	if httpClient == nil {
		return errors.New("tailscale client not configured")
	}

	bodyBytes, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/api/v2/device/%s/name", c.baseURL, url.PathEscape(deviceID))
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("tailscale set device name: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("tailscale set device name status %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}

func (c *Client) DeleteDevice(ctx context.Context, deviceID string) error {
	c.mu.RLock()
	httpClient := c.adminHTTP
	c.mu.RUnlock()

	if httpClient == nil {
		return errors.New("tailscale client not configured")
	}

	endpoint := fmt.Sprintf("%s/api/v2/device/%s", c.baseURL, url.PathEscape(deviceID))
	req, err := http.NewRequestWithContext(ctx, "DELETE", endpoint, nil)
	if err != nil {
		return err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("tailscale delete device: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil // Ignore 404
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("tailscale delete device status %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}
