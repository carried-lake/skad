# IMPORTANTE

NUNCA AGREGAR COMENTARIOS DE MAS DE 2 LINEAS DE TEXTO.
Comentar solo lo importante, reglas de negocio, funciones muy complejas.
Si se encuentra un comentario, eliminarlo o en su defecto solo dejar el titulo, la primera linea o la palabra o referencia necesaria.


# PARA CODIGO
SIEMPRE funciones atomicas, una cosa por funcion. Jamas utilizar recursivdad a no ser que sea pedido explicitamente por el lenguaje, el usuario o la documentacion de las tecnologias utilziadas en el proyecto.

## SDD y Testing
Usar SDD (OpenSpec) en lugar de TDD: las specs, proposal y tasks guían el cambio. No se exige escribir el test antes del código ni verlo fallar primero; los tests se escriben junto con la implementación o después, y sí se exige ejecutar la verificación.

## Design System
Leer `DESIGN.md` antes de trabajar en UI o estilos: define fuentes, colores, espaciado y direccion visual. Preguntar al usuario antes de apartarse. Al revisar o hacer QA de UI, marcar codigo que no coincida con `DESIGN.md`.

Responde siempre en español, incluidos planes, resúmenes y preguntas