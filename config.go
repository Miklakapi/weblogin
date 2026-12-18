package weblogin

import (
	"errors"
	"fmt"
	"time"
)

// Config is what the user of an application may set. It can be a part of the
// application's own configuration file.
type Config struct {
	LoginAttempts  int           `yaml:"login_attempts"`  // Wrong passwords before a block. Default 5, -1 means no limit.
	BlockFor       time.Duration `yaml:"block_for"`       // Default 1h.
	TrustedProxies []string      `yaml:"trusted_proxies"` // Addresses whose X-Forwarded-For is believed.
}

func (c Config) Validate() error {
	if c.LoginAttempts < -1 {
		return fmt.Errorf("login_attempts must be positive, or -1 for no limit (got: %d)", c.LoginAttempts)
	}
	if c.BlockFor < 0 {
		return errors.New("block_for must be positive (e.g. 1h)")
	}
	_, err := ParseProxies(c.TrustedProxies)

	return err
}
