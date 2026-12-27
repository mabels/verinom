package certs

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/caddyserver/certmagic"
	"github.com/mabels/verinom/internal/config"
	"github.com/mabels/verinom/internal/dns"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Manager handles ACME DNS-01 certificate issuance, renewal, and PEM export.
type Manager struct {
	storageDir string
	exportDir  string
	acmeCfg    config.ACMEConfig
	providers  map[string]dns.Provider
	logger     *slog.Logger
}

func NewManager(cfg *config.Config, providers map[string]dns.Provider, logger *slog.Logger) *Manager {
	return &Manager{
		storageDir: cfg.StorageDir,
		exportDir:  cfg.ExportDir,
		acmeCfg:    cfg.ACME,
		providers:  providers,
		logger:     logger,
	}
}

func (m *Manager) caURL() string {
	switch m.acmeCfg.CA {
	case "", "letsencrypt":
		return certmagic.LetsEncryptProductionCA
	case "letsencrypt-staging":
		return certmagic.LetsEncryptStagingCA
	default:
		return m.acmeCfg.CA
	}
}

// ManageAsync starts CertMagic management for all configured certificate groups.
// CertMagic handles initial issuance (via DNS-01 only) and background renewal.
func (m *Manager) ManageAsync(ctx context.Context, certs []config.CertConfig) error {
	if len(certs) == 0 {
		return nil
	}
	if err := os.MkdirAll(m.storageDir, 0o700); err != nil {
		return fmt.Errorf("create storage_dir %q: %w", m.storageDir, err)
	}
	if err := os.MkdirAll(m.exportDir, 0o700); err != nil {
		return fmt.Errorf("create export_dir %q: %w", m.exportDir, err)
	}

	storage := &certmagic.FileStorage{Path: m.storageDir}

	for _, c := range certs {
		prov, ok := m.providers[c.Provider]
		if !ok {
			return fmt.Errorf("certificate references unknown provider %q", c.Provider)
		}

		var magic *certmagic.Config
		cache := certmagic.NewCache(certmagic.CacheOptions{
			GetConfigForCert: func(_ certmagic.Certificate) (*certmagic.Config, error) {
				return magic, nil
			},
		})

		magic = certmagic.New(cache, certmagic.Config{
			Storage: storage,
			OnEvent: func(evCtx context.Context, event string, data map[string]any) error {
				if event == "cert_obtained" {
					if identifier, ok := data["identifier"].(string); ok {
						if err := m.exportDomain(evCtx, magic, identifier); err != nil {
							m.logger.Error("failed to export certificate", "domain", identifier, "err", err)
						}
					}
				}
				return nil
			},
		})

		issuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
			CA:                      m.caURL(),
			Email:                   m.acmeCfg.Email,
			Agreed:                  m.acmeCfg.Agreed,
			DisableHTTPChallenge:    true,
			DisableTLSALPNChallenge: true,
			DNS01Solver: &certmagic.DNS01Solver{
				DNSManager: certmagic.DNSManager{
					DNSProvider: prov,
				},
			},
		})
		magic.Issuers = []certmagic.Issuer{issuer}

		if err := magic.ManageAsync(ctx, c.Domains); err != nil {
			return fmt.Errorf("manage certs for %v: %w", c.Domains, err)
		}
		m.logger.Info("managing certificates via DNS-01", "domains", c.Domains, "provider", c.Provider)
	}

	return nil
}

func (m *Manager) exportDomain(ctx context.Context, magic *certmagic.Config, domain string) error {
	cert, err := magic.CacheManagedCertificate(ctx, domain)
	if err != nil {
		return fmt.Errorf("load managed cert %q: %w", domain, err)
	}

	var certPEM []byte
	var parsedCerts []*x509.Certificate
	for _, der := range cert.Certificate.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		})...)
		if c, err := x509.ParseCertificate(der); err == nil {
			parsedCerts = append(parsedCerts, c)
		}
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return fmt.Errorf("marshal private key for %q: %w", domain, err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyDER,
	})

	dir := filepath.Join(m.exportDir, domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "fullchain.pem"), certPEM, 0o644); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "privkey.pem"), keyPEM, 0o600); err != nil {
		return err
	}
	if len(parsedCerts) > 0 {
		pfxData, err := pkcs12.Modern.Encode(cert.PrivateKey, parsedCerts[0], parsedCerts[1:], "")
		if err != nil {
			return fmt.Errorf("encode pkcs12 for %q: %w", domain, err)
		}
		if err := writeAtomic(filepath.Join(dir, "cert.pfx"), pfxData, 0o600); err != nil {
			return err
		}
	}

	m.logger.Info("exported certificate", "domain", domain, "dir", dir)
	return nil
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
