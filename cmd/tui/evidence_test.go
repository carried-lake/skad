package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestVersionSkadEnObservacion(t *testing.T) {
	t.Chdir("../..")
	db := filepath.Join(t.TempDir(), "version.db")
	original := version
	t.Cleanup(func() { version = original })

	for _, want := range []string{"9.8.7", "dev"} {
		version = want
		var out, errOut bytes.Buffer
		code := inventoryCommand([]string{
			"--fixtures", "--json", "--db", db, "--host", "ci-web-01",
		}, &out, &errOut, func(string) string { return "" }, os.Hostname)
		if code != 0 {
			t.Fatalf("inventoryCommand(%s) código = %d, stderr = %s", want, code, errOut.String())
		}
		local, err := openStore(db)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		scan, err := local.LatestScan(context.Background())
		if err != nil {
			local.Close()
			t.Fatalf("LatestScan: %v", err)
		}
		if scan.VersionSkad != want {
			local.Close()
			t.Fatalf("versión de escaneo = %q, quiero %q", scan.VersionSkad, want)
		}
		if len(scan.Observations) == 0 {
			local.Close()
			t.Fatal("el escaneo no guardó observaciones")
		}
		for _, obs := range scan.Observations {
			if obs.VersionSkad != want {
				local.Close()
				t.Fatalf("observación con versión %q, quiero %q", obs.VersionSkad, want)
			}
		}
		if err := local.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
}
