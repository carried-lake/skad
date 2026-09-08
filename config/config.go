package config

import (
	"errors"
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

type Config struct {
	DatabaseURL     string
	ServerPort      string
	ServerBind      string
	APIKey          string
	HNMaxItems      int
	HNWorkers       int
	HNRPS           float64
	SyncInterval    string
	NVDAPIKey       string
	CVESyncInterval string
	CVESyncDays     int
	LogLevel        string
	LogDir          string
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	cfg := &Config{
		DatabaseURL:     getEnv("DATABASE_URL", ""),
		ServerPort:      getEnv("SERVER_PORT", "8080"),
		ServerBind:      getEnv("SERVER_BIND", ""),
		APIKey:          getEnv("API_KEY", ""),
		HNMaxItems:      getEnvInt("HN_MAX_ITEMS", 50),
		HNWorkers:       getEnvInt("HN_WORKERS", 8),
		HNRPS:           getEnvFloat("HN_RPS", 5),
		SyncInterval:    getEnv("SYNC_INTERVAL", "1h"),
		NVDAPIKey:       getEnv("NVD_API_KEY", ""),
		CVESyncInterval: getEnv("CVE_SYNC_INTERVAL", "6h"),
		CVESyncDays:     getEnvInt("CVE_SYNC_DAYS", 7),
		LogLevel:        getEnv("LOG_LEVEL", "info"),
		LogDir:          getEnv("LOG_DIR", "logs"),
	}

	if cfg.DatabaseURL == "" {
		return nil, errors.New("config: DATABASE_URL no está definida en el entorno")
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if value, ok := os.LookupEnv(key); ok {
		if parsed, err := strconv.Atoi(value); err == nil {
			return parsed
		}
	}
	return fallback
}

func getEnvFloat(key string, fallback float64) float64 {
	if value, ok := os.LookupEnv(key); ok {
		if parsed, err := strconv.ParseFloat(value, 64); err == nil {
			return parsed
		}
	}
	return fallback
}
