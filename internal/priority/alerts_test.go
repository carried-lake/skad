package priority

import (
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
)

func TestDecideCVEConAlertaCSIRT(t *testing.T) {
	alert := []catalog.Alert{{Country: "CL", Code: "AVC26-00001", Date: "2026-10-13"}}
	cases := []struct {
		name      string
		candidate Candidate
		want      Action
	}{
		{
			name:      "expuesto alta alertada",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", Exposed: true, Alerted: true, Alerts: alert},
			want:      ActionActuar,
		},
		{
			name:      "expuesto media alertada",
			candidate: Candidate{Kind: KindCVE, Severity: "MEDIA", Exposed: true, Alerted: true, Alerts: alert},
			want:      ActionRevisar,
		},
		{
			name:      "no expuesto alta alertada",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", Alerted: true, Alerts: alert},
			want:      ActionRevisar,
		},
		{
			name:      "alerta sola no promueve",
			candidate: Candidate{Kind: KindCVE, Severity: "ALTA", Exposed: true, Alerts: alert},
			want:      ActionRevisar,
		},
	}
	for _, tc := range cases {
		if got := Decide(tc.candidate, DefaultEPSSThreshold); got != tc.want {
			t.Fatalf("%s: Decide = %q, quiero %q", tc.name, got, tc.want)
		}
	}
}

func TestBuildExcepcionAlertaCSIRT(t *testing.T) {
	candidates := []Candidate{
		{Key: "cve:media-alerta", Kind: KindCVE, Severity: "MEDIA", Alerted: true},
		{Key: "cve:baja-alerta", Kind: KindCVE, Severity: "BAJA", Alerted: true},
		{Key: "cve:media", Kind: KindCVE, Severity: "MEDIA"},
	}

	report := Build(candidates, LevelAlta, DefaultEPSSThreshold)
	if len(report.Revisar) != 2 {
		t.Fatalf("revisar = %+v, quiero 2", report.Revisar)
	}
	if report.HiddenRevisar.Media != 1 || report.HiddenRevisar.Baja != 0 {
		t.Fatalf("hidden revisar = %+v", report.HiddenRevisar)
	}
}
