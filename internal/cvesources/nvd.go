package cvesources

import (
	"context"
	"fmt"
	"strings"

	"github.com/fabian/api-noticias-y-cves/internal/nvd"
)

// NVDClient es la parte del cliente NVD que usa el adaptador.
type NVDClient interface {
	GetByID(ctx context.Context, cveID string) (*nvd.CVE, error)
}

// NVD envuelve el cliente NVD existente para aportar CPE y CVSS.
type NVD struct {
	client  NVDClient
	enabled bool
}

// NewNVD crea el adaptador. Sin key (enabled=false) la fuente se omite.
func NewNVD(client NVDClient, enabled bool) *NVD {
	return &NVD{client: client, enabled: enabled}
}

// Name identifica la fuente.
func (n *NVD) Name() string { return SourceNVD }

// ByID devuelve el CVE mapeado o ErrSkipped cuando no hay key.
func (n *NVD) ByID(ctx context.Context, cveID string) (Record, error) {
	if n == nil || !n.enabled || n.client == nil {
		return Record{}, ErrSkipped
	}
	cve, err := n.client.GetByID(ctx, cveID)
	if err != nil {
		return Record{}, fmt.Errorf("%w: nvd: %v", ErrUnavailable, err)
	}
	if cve == nil {
		return Record{}, ErrNotFound
	}
	return nvdRecord(*cve), nil
}

func nvdRecord(cve nvd.CVE) Record {
	record := Record{
		CVEID:       normalizeID(cve.ID),
		Description: strings.TrimSpace(cve.Description),
		Severity:    strings.TrimSpace(cve.Severity),
		CVSSScore:   cve.CVSSScore,
		CVSSVector:  cve.CVSSVector,
		Published:   cve.Published,
		Updated:     cve.LastModified,
	}
	for _, product := range cve.Products {
		record.Products = append(record.Products, Product{
			Vendor:  product.Vendor,
			Product: product.Product,
			CPE:     product.CPE,
		})
	}
	for _, reference := range cve.References {
		record.References = append(record.References, reference.URL)
	}
	return record
}
