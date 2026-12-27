package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	OwnerID      string                    `yaml:"owner_id"`
	SyncInterval time.Duration             `yaml:"sync_interval"`
	StorageDir   string                    `yaml:"storage_dir"`
	ExportDir    string                    `yaml:"export_dir"`
	ACME         ACMEConfig                `yaml:"acme"`
	Providers    map[string]ProviderConfig `yaml:"providers"`
	Zones        []ZoneConfig              `yaml:"zones"`
	Certificates []CertConfig              `yaml:"certificates"`
}

type ACMEConfig struct {
	Email  string `yaml:"email"`
	CA     string `yaml:"ca"` // "letsencrypt", "letsencrypt-staging", or custom ACME directory URL
	Agreed bool   `yaml:"agreed"`
}

type ProviderConfig struct {
	Type     string            `yaml:"type"` // e.g. "cloudflare", "memory"
	APIToken string            `yaml:"api_token"`
	Options  map[string]string `yaml:"options"`
}

type ZoneConfig struct {
	Zone     string         `yaml:"zone"`     // e.g. "example.com."
	Provider string         `yaml:"provider"` // key in Config.Providers
	Records  []RecordConfig `yaml:"records"`
}

type RecordConfig struct {
	Name  string        `yaml:"name"`  // relative to zone, e.g. "app" or "@"
	Type  string        `yaml:"type"`  // "A", "AAAA", "CNAME"
	Value string        `yaml:"value"` // IP or target
	TTL   time.Duration `yaml:"ttl"`
}

type CertConfig struct {
	Domains  []string `yaml:"domains"`
	Provider string   `yaml:"provider"` // key in Config.Providers
}

// Load reads a YAML/JSON config file, expands ${ENV_VAR} references, applies defaults, and validates it.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	expanded := os.ExpandEnv(string(raw))

	var cfg Config
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.OwnerID == "" {
		c.OwnerID = "verinom"
	}
	if c.SyncInterval <= 0 {
		c.SyncInterval = 5 * time.Minute
	}
	if c.StorageDir == "" {
		c.StorageDir = "./data/certmagic"
	}
	if c.ExportDir == "" {
		c.ExportDir = "./data/certs"
	}
	if c.ACME.CA == "" {
		c.ACME.CA = "letsencrypt"
	}
	for i := range c.Zones {
		if !strings.HasSuffix(c.Zones[i].Zone, ".") {
			c.Zones[i].Zone += "."
		}
		for j := range c.Zones[i].Records {
			if c.Zones[i].Records[j].TTL <= 0 {
				c.Zones[i].Records[j].TTL = 5 * time.Minute
			}
			c.Zones[i].Records[j].Type = strings.ToUpper(strings.TrimSpace(c.Zones[i].Records[j].Type))
		}
	}
}

func (c *Config) Validate() error {
	if len(c.Providers) == 0 {
		return fmt.Errorf("config: at least one provider must be defined")
	}
	for name, p := range c.Providers {
		if p.Type == "" {
			return fmt.Errorf("config: provider %q missing type", name)
		}
	}
	for _, z := range c.Zones {
		if z.Zone == "" || z.Zone == "." {
			return fmt.Errorf("config: zone name cannot be empty")
		}
		if _, ok := c.Providers[z.Provider]; !ok {
			return fmt.Errorf("config: zone %q references unknown provider %q", z.Zone, z.Provider)
		}
		for _, r := range z.Records {
			if r.Name == "" || r.Type == "" || r.Value == "" {
				return fmt.Errorf("config: zone %q has incomplete record %+v", z.Zone, r)
			}
		}
	}
	for i, cert := range c.Certificates {
		if len(cert.Domains) == 0 {
			return fmt.Errorf("config: certificates[%d] has no domains", i)
		}
		if _, ok := c.Providers[cert.Provider]; !ok {
			return fmt.Errorf("config: certificates[%d] references unknown provider %q", i, cert.Provider)
		}
	}
	return nil
}
