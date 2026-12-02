package db

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CVE corpus importer: walks a local clone of CVEProject/cvelistV5 and upserts
// every CVE into cve_corpus. Network-free at import time — the operator (or the
// update endpoint) keeps the clone fresh with git; this only reads files.

// cveListV5 mirrors the cvelistV5 JSON envelope, only the fields we keep.
type cveListV5 struct {
	CveMetadata struct {
		CveID string `json:"cveId"`
		State string `json:"state"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Affected []struct {
				Vendor  string `json:"vendor"`
				Product string `json:"product"`
			} `json:"affected"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"cna"`
	} `json:"containers"`
}

// Progress reports import progress; nil is fine.
type Progress func(done, total int, msg string)

func parseCveJSON(path string) (CVESpec, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return CVESpec{}, false
	}
	var doc cveListV5
	if err := json.Unmarshal(data, &doc); err != nil {
		return CVESpec{}, false
	}
	id := doc.CveMetadata.CveID
	if id == "" || doc.CveMetadata.State == "REJECTED" {
		return CVESpec{}, false
	}
	desc := ""
	for _, d := range doc.Containers.CNA.Descriptions {
		if d.Lang == "en" && strings.TrimSpace(d.Value) != "" {
			desc = d.Value
			break
		}
	}
	if desc == "" {
		return CVESpec{}, false
	}
	spec := CVESpec{
		CVEID:       id,
		Year:        cveYearOf(id),
		Description: desc,
		Refs:        []string{},
	}
	if len(doc.Containers.CNA.Affected) > 0 {
		spec.Vendor = doc.Containers.CNA.Affected[0].Vendor
		spec.Product = doc.Containers.CNA.Affected[0].Product
	}
	seen := map[string]bool{}
	for _, r := range doc.Containers.CNA.References {
		if u := strings.TrimSpace(r.URL); u != "" && !seen[u] && len(spec.Refs) < 8 {
			seen[u] = true
			spec.Refs = append(spec.Refs, u)
		}
	}
	return spec, true
}

// pullCveRepo refreshes the clone when it is already a git checkout; a fresh
// clone is the operator's job (the repo is ~1 GB).
func pullCveRepo(repoDir string) error {
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); err != nil {
		return nil // not a checkout; import whatever is on disk
	}
	cmd := exec.Command("git", "-C", repoDir, "pull", "--ff-only")
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// ImportCveRepo imports (upsert) the corpus from repoDir. years filters to
// cves/<year> subtrees; empty means every year. Progress is optional.
func ImportCveRepo(ctx context.Context, d *DB, repoDir string, years []int, progress Progress) (imported, skipped int, err error) {
	if err := pullCveRepo(repoDir); err != nil {
		return 0, 0, fmt.Errorf("git pull %s: %w", repoDir, err)
	}
	want := map[int]bool{}
	for _, y := range years {
		want[y] = true
	}
	root := filepath.Join(repoDir, "cves")
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0, err
	}
	// collect the file list first so progress has a real total
	var files []string
	for _, yearDir := range entries {
		if !yearDir.IsDir() {
			continue
		}
		var y int
		if _, err := fmt.Sscanf(yearDir.Name(), "%d", &y); err != nil {
			continue
		}
		if len(want) > 0 && !want[y] {
			continue
		}
		_ = filepath.WalkDir(filepath.Join(root, yearDir.Name()), func(p string, e fs.DirEntry, werr error) error {
			if werr == nil && !e.IsDir() && strings.HasSuffix(p, ".json") {
				files = append(files, p)
			}
			return nil
		})
	}
	total := len(files)
	start := time.Now()
	batch := make([]CVESpec, 0, 500)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		n, err := d.UpsertCVESpecs(ctx, batch)
		imported += int(n)
		batch = batch[:0]
		return err
	}
	for i, p := range files {
		select {
		case <-ctx.Done():
			return imported, skipped, ctx.Err()
		default:
		}
		if spec, ok := parseCveJSON(p); ok {
			batch = append(batch, spec)
		} else {
			skipped++
		}
		if len(batch) >= 500 {
			if err := flush(); err != nil {
				return imported, skipped, err
			}
		}
		if progress != nil && (i%5000 == 0 || i == total-1) {
			progress(i+1, total, fmt.Sprintf("%d/%d files, %d imported (%s elapsed)", i+1, total, imported, time.Since(start).Round(time.Second)))
		}
	}
	if err := flush(); err != nil {
		return imported, skipped, err
	}
	return imported, skipped, nil
}
