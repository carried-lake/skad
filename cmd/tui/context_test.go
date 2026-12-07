package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestNewContextLoaderUsaFixtures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cve-context.json")
	body := `{
	  "CVE-2026-1234": {
	    "updated_at": "2026-12-02T10:00:00Z",
	    "hn": [{"title": "mención esperada", "points": 7}],
	    "nvd": [{"url": "https://example.com/aviso", "source": "vendor", "tags": ["Patch"]}]
	  }
	}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("escribir fixture: %v", err)
	}

	loader := newContextLoader(nil, 5, "", true, path)
	hn, err := loader.LoadHN(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadHN: %v", err)
	}
	if len(hn.Mentions) != 1 || hn.Mentions[0].Title != "mención esperada" {
		t.Fatalf("menciones = %+v", hn.Mentions)
	}

	refs, err := loader.LoadNVD(context.Background(), "CVE-2026-1234")
	if err != nil {
		t.Fatalf("LoadNVD: %v", err)
	}
	if len(refs.References) != 1 || refs.References[0].Source != "vendor" {
		t.Fatalf("referencias = %+v", refs.References)
	}
}
