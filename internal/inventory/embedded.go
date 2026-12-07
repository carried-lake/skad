package inventory

import _ "embed"

// EmbeddedMapping es la copia curada de demo/mapping.json que viaja en el binario.
//
//go:embed mapping.default.json
var EmbeddedMapping []byte
