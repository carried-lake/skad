# Spec Delta

## ADDED Requirements

### Requirement: Push de escaneo en cada ciclo

Si `SKAD_SERVER_URL` está configurada, cada ciclo de `watch` que guardó su
escaneo SHALL enviarlo al servidor central después de encolar y entregar los
eventos locales, usando el timeout del cliente de push. Un fallo de push SHALL
registrarse como warning, SHALL NOT cambiar el resultado de error del ciclo ni
alterar la outbox, y el siguiente ciclo SHALL reintentar con el escaneo nuevo.
Sin URL no se hace push y un guardado fallido no envía escaneo.

#### Scenario: Push exitoso del ciclo

- **WHEN** `watch` corre con `SKAD_SERVER_URL` y `SKAD_API_KEY` válidos, guarda
  el escaneo y el servidor responde 200
- **THEN** el ciclo envía el payload v2 del escaneo
- **AND** el ciclo termina sin error

#### Scenario: Servidor caído

- **WHEN** el servidor no responde o devuelve un error al hacer push
- **THEN** el ciclo registra un warning que menciona el fallo de push
- **AND** el ciclo termina con éxito y la outbox local de alertas no cambia
- **AND** el ciclo siguiente vuelve a intentar el push

#### Scenario: Orden con alertas locales

- **WHEN** el ciclo tiene alertas locales y el servidor de push está lento
- **THEN** las alertas locales se encolan y entregan antes de intentar el push
- **AND** el timeout del push no evita la entrega local

#### Scenario: Sin URL configurada

- **WHEN** `watch` corre sin `SKAD_SERVER_URL`
- **THEN** no realiza ningún request de push
- **AND** el comportamiento del ciclo y de la outbox no cambia

#### Scenario: Guardado fallido

- **WHEN** el guardado local del escaneo falla en un ciclo
- **THEN** el ciclo no envía escaneo al servidor
- **AND** el ciclo falla por el guardado como antes
