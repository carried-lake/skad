package models

import "time"

type Noticia struct {
	ID               string     `json:"id" db:"id"`
	HnID             int64      `json:"hn_id" db:"hn_id"`
	Titulo           string     `json:"titulo" db:"titulo"`
	URL              string     `json:"url" db:"url"`
	Contenido        string     `json:"contenido" db:"contenido"`
	Autor            string     `json:"autor" db:"autor"`
	Puntuacion       int        `json:"puntuacion" db:"puntuacion"`
	Fuente           string     `json:"fuente" db:"fuente"`
	FechaPublicacion *time.Time `json:"fecha_publicacion" db:"fecha_publicacion"`
	CreadoEn         time.Time  `json:"creado_en" db:"creado_en"`
	Categorias       []string   `json:"categorias" db:"categorias"`
}
