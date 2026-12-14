package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// DefaultConfigDir is where config.json and certs/ live in production.
const DefaultConfigDir = "/etc/node-backend"

// DefaultStateDir is where state.json lives in production.
const DefaultStateDir = "/var/lib/node-backend"

// Config is the agent configuration written by `join` and read by `run`.
// It is stored at <config-dir>/config.json with mode 0600.
//
// Slice 2 fields (XrayPath, XrayConfigPath, ControlAddr, APIPort) are
// optional in the file: loadConfig fills the defaults below, so a
// config written by agent 0.1.0 keeps working after upgrade.
type Config struct {
	PanelURL string `json:"panel_url"`
	NodeID   int    `json:"node_id"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	Insecure bool   `json:"insecure"`
	// XrayPath is the Xray-core binary (slice 2). Empty = default.
	XrayPath string `json:"xray_path,omitempty"`
	// XrayConfigPath is where the agent writes the rendered Xray config
	// (slice 2). Empty = <config-dir>/xray.json.
	XrayConfigPath string `json:"xray_config_path,omitempty"`
	// ControlAddr is the loopback control API listen address (slice 2).
	// Only 127.0.0.1 / ::1 are accepted; anything else refuses to start.
	ControlAddr string `json:"control_addr,omitempty"`
	// APIPort is the Xray gRPC API port on 127.0.0.1 (slice 2).
	// 0 = defaultAPIPort.
	APIPort int `json:"api_port,omitempty"`
	// SingboxPath is the sing-box binary (slice 5). Empty = default.
	SingboxPath string `json:"singbox_path,omitempty"`
	// SingboxConfigPath is where the agent writes the rendered
	// sing-box config (slice 5). Empty = <config-dir>/sing-box.json.
	SingboxConfigPath string `json:"singbox_config_path,omitempty"`
	// SpoolPath is where unconfirmed traffic windows are queued
	// (slice 4). Empty = <config-dir>/spool.json.
	SpoolPath string `json:"spool_path,omitempty"`
	// XrayAccessLogPath is the Xray access log the agent reads
	// for connection-source collection (0.1.20). Empty = beside
	// the spool file (xray-access.log in the spool's directory).
	XrayAccessLogPath string `json:"xray_access_log_path,omitempty"`
	// RealmConfigPath is the realm config.toml this agent writes when
	// the panel hands it a relay config (slice 8, co-located relay
	// +node). Empty = /etc/realm/config.toml.
	RealmConfigPath string `json:"realm_config_path,omitempty"`
	// RealmBin is the realm binary used to restart realm after the
	// agent writes a relay config (slice 8). Empty = /usr/local/bin/realm.
	RealmBin string `json:"realm_bin,omitempty"`
}

// defaultSingboxPath is where the install script puts the sing-box binary.
const defaultSingboxPath = "/usr/local/bin/sing-box"

// defaultSingboxV2RayAddr is the sing-box V2Ray API stats listen
// address (slice 5, per-inbound + per-user metering, build plan
// §9.4). Loopback only — a security invariant, not a deployment
// value: the API exposes live traffic counters and must never
// listen on a public address.
const defaultSingboxV2RayAddr = "127.0.0.1:18083"

// defaultControlAddr is the loopback control API address.
const defaultControlAddr = "127.0.0.1:18081"

// applyDefaults fills slice-2 fields that an older config file lacks.
func (c *Config) applyDefaults(configDir string) {
	if c.XrayPath == "" {
		c.XrayPath = defaultXrayPath
	}
	if c.XrayConfigPath == "" {
		c.XrayConfigPath = filepath.Join(configDir, "xray.json")
	}
	if c.ControlAddr == "" {
		c.ControlAddr = defaultControlAddr
	}
	if c.APIPort == 0 {
		c.APIPort = defaultAPIPort
	}
	if c.SingboxPath == "" {
		c.SingboxPath = defaultSingboxPath
	}
	if c.SingboxConfigPath == "" {
		c.SingboxConfigPath = filepath.Join(configDir, "sing-box.json")
	}
	if c.SpoolPath == "" {
		c.SpoolPath = filepath.Join(configDir, "spool.json")
	}
	if c.XrayAccessLogPath == "" {
		c.XrayAccessLogPath = filepath.Join(filepath.Dir(c.SpoolPath), "xray-access.log")
	}
	if c.RealmConfigPath == "" {
		c.RealmConfigPath = defaultRealmConfigPath
	}
	if c.RealmBin == "" {
		c.RealmBin = defaultRealmBin
	}
}

// xrayAccessLogPath resolves the Xray access-log path (0.1.20):
// the configured value, else beside the spool file, else beside
// the rendered Xray config. "" means no derivable location
// (collection degrades to sing-box only).
func (c *Config) xrayAccessLogPath() string {
	if c == nil {
		return ""
	}
	if c.XrayAccessLogPath != "" {
		return c.XrayAccessLogPath
	}
	if c.SpoolPath != "" {
		return filepath.Join(filepath.Dir(c.SpoolPath), "xray-access.log")
	}
	if c.XrayConfigPath != "" {
		return filepath.Join(filepath.Dir(c.XrayConfigPath), "xray-access.log")
	}
	return ""
}

// certFilePath returns the client certificate path for a config dir.
func certFilePath(configDir string) string {
	return filepath.Join(configDir, "certs", "node.crt")
}

// keyFilePath returns the client private key path for a config dir.
func keyFilePath(configDir string) string {
	return filepath.Join(configDir, "certs", "node.key")
}

// loadConfig reads <config-dir>/config.json.
func loadConfig(configDir string) (*Config, error) {
	data, err := os.ReadFile(filepath.Join(configDir, "config.json"))
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", filepath.Join(configDir, "config.json"), err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.PanelURL == "" || cfg.NodeID == 0 || cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, fmt.Errorf("config incomplete: panel_url, node_id, cert_file and key_file are all required")
	}
	cfg.applyDefaults(configDir)
	return &cfg, nil
}

// writeFileAtomic writes data to path with mode perm via a temp file in
// the same directory followed by rename, so a crash never leaves a
// half-written file behind.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename to %s: %w", path, err)
	}
	return nil
}

// saveConfig writes cfg to <config-dir>/config.json with mode 0600.
func saveConfig(configDir string, cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(filepath.Join(configDir, "config.json"), data, 0o600)
}
