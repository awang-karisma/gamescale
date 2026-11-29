package enrollment

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const StateFileName = "gamescale-client.json"

type ClientState struct {
	ControlURL   string `json:"controlURL"`
	Token        string `json:"token"`
	EnrollmentID string `json:"enrollmentID"`
	Hostname     string `json:"hostname"`
	Server       string `json:"server"`
	Status       string `json:"status"`
}

func stateFilePath(stateDir string) string {
	return filepath.Join(stateDir, StateFileName)
}

func LoadState(stateDir string) (*ClientState, error) {
	path := stateFilePath(stateDir)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read state file: %w", err)
	}

	var state ClientState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("unmarshal state file: %w", err)
	}
	return &state, nil
}

func SaveState(stateDir string, state *ClientState) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}

	path := stateFilePath(stateDir)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write state file: %w", err)
	}
	return nil
}

func ClearState(stateDir string) error {
	path := stateFilePath(stateDir)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove state file: %w", err)
	}
	return nil
}
