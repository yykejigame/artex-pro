// cveimport populates the offline CVE corpus (db/migrations/0020_cve_corpus.sql)
// from a local clone of CVEProject/cvelistV5. One-off or cron-friendly; the
// server's POST /api/cve/update runs the same importer in-process.
//
//	go run ./cmd/cveimport --config ./config.json --repo /path/to/cvelistV5 [--update] [--years 2024,2025,2026]
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type dbConfig struct {
	Database struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		User     string `json:"user"`
		Password string `json:"password"`
		DBName   string `json:"dbname"`
		SSLMode  string `json:"sslmode"`
	} `json:"database"`
}

func main() {
	cfgPath := flag.String("config", "config.json", "ARTEX config.json (database fields)")
	repo := flag.String("repo", "", "path to the cvelistV5 clone")
	yearsFlag := flag.String("years", "", "comma-separated year filter, e.g. 2024,2025,2026 (empty = all)")
	flag.Parse()
	if *repo == "" {
		log.Fatal("--repo is required (path to a cvelistV5 clone)")
	}
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg dbConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if cfg.Database.SSLMode == "" {
		cfg.Database.SSLMode = "disable"
	}
	dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		cfg.Database.Host, cfg.Database.Port, cfg.Database.User, cfg.Database.Password, cfg.Database.DBName, cfg.Database.SSLMode)
	sqldb, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer sqldb.Close()
	d := &db.DB{DB: sqldb}

	var years []int
	if *yearsFlag != "" {
		for _, p := range strings.Split(*yearsFlag, ",") {
			var y int
			if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &y); err == nil && y >= 1999 {
				years = append(years, y)
			}
		}
	}
	// ImportCveRepo runs `git pull --ff-only` itself when --repo is a checkout.
	imported, skipped, err := db.ImportCveRepo(context.Background(), d, *repo, years, func(done, total int, msg string) {
		log.Printf("[cveimport] %s", msg)
	})
	if err != nil {
		log.Fatalf("import: %v", err)
	}
	log.Printf("[cveimport] done: imported=%d skipped=%d", imported, skipped)
}
