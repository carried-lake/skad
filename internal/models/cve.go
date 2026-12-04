package models

import "time"

type CVE struct {
	ID               string     `json:"id" db:"id"`
	CveID            string     `json:"cve_id" db:"cve_id"`
	Descripcion      string     `json:"descripcion" db:"descripcion"`
	Severidad        string     `json:"severidad" db:"severidad"`
	Producto         string     `json:"producto" db:"producto"`
	FechaPublicacion *time.Time `json:"fecha_publicacion" db:"fecha_publicacion"`
	CreadoEn         time.Time  `json:"creado_en" db:"creado_en"`
}
