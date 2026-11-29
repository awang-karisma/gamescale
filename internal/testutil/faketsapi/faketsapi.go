package faketsapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"gamescale/control/tsapi"
	"tailscale.com/tstest/integration/testcontrol"
)

type Server struct {
	server     *httptest.Server
	mu         sync.Mutex
	devices    map[string]tsapi.Device
	tc         *testcontrol.Server
	controlURL string
	authKey    string
}

func (s *Server) BindTestControl(tc *testcontrol.Server, controlURL, authKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tc = tc
	s.controlURL = controlURL
	s.authKey = authKey
}

func NewServer() *Server {
	s := &Server{
		devices: make(map[string]tsapi.Device),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v2/oauth/token", s.handleToken)
	mux.HandleFunc("POST /api/v2/tailnet/{tailnet}/keys", s.handleCreateKey)
	mux.HandleFunc("GET /api/v2/tailnet/{tailnet}/devices", s.handleListDevices)
	mux.HandleFunc("POST /api/v2/device/{id}/authorized", s.handleAuthorizeDevice)
	mux.HandleFunc("POST /api/v2/device/{id}/name", s.handleSetDeviceName)
	mux.HandleFunc("DELETE /api/v2/device/{id}", s.handleDeleteDevice)

	s.server = httptest.NewServer(mux)
	return s
}

func (s *Server) URL() string {
	return s.server.URL
}

func (s *Server) Close() {
	s.server.Close()
}

func (s *Server) AddDevice(d tsapi.Device) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[d.ID] = d
}

func (s *Server) GetDevice(id string) (tsapi.Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	return d, ok
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "fake-ts-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
	})
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	authKey := s.authKey
	s.mu.Unlock()

	var b [4]byte
	_, _ = rand.Read(b[:])
	keyID := "k-" + hex.EncodeToString(b[:])
	if authKey == "" {
		authKey = "tskey-auth-mock-" + hex.EncodeToString(b[:])
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":  keyID,
		"key": authKey,
	})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var list []tsapi.Device
	for _, d := range s.devices {
		list = append(list, d)
	}
	if s.tc != nil {
		for _, n := range s.tc.AllNodes() {
			id := fmt.Sprintf("dev-%d", n.ID)
			var host string
			if n.Hostinfo.Valid() {
				host = n.Hostinfo.Hostname()
			}
			tags := n.Tags
			if len(tags) == 0 {
				if strings.HasPrefix(host, "gamescale-client") {
					tags = []string{"tag:gamescale-client"}
				} else if strings.HasPrefix(host, "gamescale-server") {
					tags = []string{"tag:gamescale-server"}
				}
			}
			list = append(list, tsapi.Device{
				ID:         id,
				NodeID:     fmt.Sprintf("%d", n.ID),
				NodeKey:    n.Key.String(),
				Hostname:   host,
				Name:       host,
				Authorized: n.MachineAuthorized,
				Tags:       tags,
			})
		}
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"devices": list,
	})
}

func (s *Server) handleAuthorizeDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Authorized bool `json:"authorized"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.devices[id]; ok {
		d.Authorized = body.Authorized
		s.devices[id] = d
		w.WriteHeader(http.StatusOK)
		return
	}
	if s.tc != nil {
		for _, n := range s.tc.AllNodes() {
			if fmt.Sprintf("dev-%d", n.ID) == id {
				if body.Authorized {
					s.tc.CompleteDeviceApproval(s.controlURL, s.controlURL+"/admin", &n.Key)
				}
				w.WriteHeader(http.StatusOK)
				return
			}
		}
	}
	http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
}

func (s *Server) handleSetDeviceName(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.devices[id]; ok {
		d.Name = body.Name
		s.devices[id] = d
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.devices, id)
	w.WriteHeader(http.StatusOK)
}
