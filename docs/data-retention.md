# Retencion y eliminacion

La politica de retencion del MVP debe minimizar el tiempo de vida de originales y resultados.

## Politica inicial

- Los documentos originales se almacenaran solo en almacenamiento temporal aislado.
- Las claves fisicas no deben derivarse del nombre original.
- La ruta interna no debe exponerse al frontend.
- Cada archivo debe asociarse a usuario, job, documento, hash y TTL.
- Los originales deben eliminarse al completar el procesamiento o al vencer el TTL configurado.
- Los anonimizados tambien quedan sujetos a TTL y eliminacion manual autorizada.

## Limites tecnicos

La eliminacion fisica absoluta no puede garantizarse en todos los medios. SSD, snapshots, backups y storage gestionado pueden conservar bloques aun despues de una eliminacion logica. Por eso el diseno debe priorizar:

- retencion minima;
- cifrado en reposo cuando sea viable;
- exclusion de backups para carpetas temporales;
- destruccion de claves cuando corresponda;
- verificacion de inaccesibilidad desde la aplicacion.

## Implementacion actual

La implementacion actual crea claves temporales bajo:

```txt
tmp-storage/users/{userIdHash}/jobs/{jobId}/original/{uuid}.{ext}
```

El nombre original se reemplaza por hash en metadatos. La limpieza automatica y eliminacion manual quedan para la fase de hardening.
El nombre original se reemplaza por hash en metadatos. La eliminacion manual borra originales y anonimizados, marca el job como eliminado y registra auditoria no sensible. La limpieza automatica por TTL se ejecuta fuera del entorno de pruebas. En entornos serverless se debe programar una corrida dedicada con:

```bash
pnpm --filter @document-anonymizer/api cleanup:retention
```

## Garantias de retencion

- **Borrado verificado**: cada borrado comprueba que el archivo ya no existe; si falla, el job no se marca como eliminado y se registra `deletion_completed` con resultado `failure`. `DELETE /jobs/:jobId` responde 500 `deletion_failed` en ese caso.
- **Originales de corta vida**: los originales no PDF se borran apenas termina la anonimizacion; el PDF original solo se conserva si hace falta para redactar sobre el documento.
- **Limpieza de metadatos**: al eliminar o expirar un job se borran las detecciones y se anulan claves y hashes (`markJobDeleted`). No se persiste `contextWindowHash`, y los hashes de valores usan HMAC con clave (`SESSION_SECRET`), no SHA-256 simple.
- **Barrido de huerfanos**: `runRetentionCycle` borra archivos sin job activo tras un periodo de gracia (minimo 10 min) y reporta `{deletedJobs, failedJobs, orphanFilesRemoved}`.
- **Prueba de purga**: `GET /jobs/:jobId/deletion-proof` informa si queda algun rastro del job.
- **Prueba canario**: `apps/api/tests/retention.test.ts` sube un documento con marcadores unicos y verifica que, tras eliminar, no queda rastro en disco ni en el repositorio.

## Modo efimero

Con `PROCESSING_MODE=ephemeral` (valor por defecto cuando `VERCEL=1`) el documento se procesa en memoria: no se escribe en disco ni en base de datos y `/jobs/:id` responde 404. Los resultados viven solo en el navegador. `GET /uploads/limits` anuncia `processingMode`. Con `PROCESSING_MODE=persistent` se mantiene el flujo con almacenamiento temporal descrito arriba.

## Limpieza programada

- Proceso largo: intervalo `RETENTION_CLEANUP_INTERVAL_MS` y una corrida al arrancar.
- Vercel: `api/cron/retention.ts` (diario, `vercel.json`), protegido con `Authorization: Bearer $CRON_SECRET`; responde 503 si `CRON_SECRET` no esta definido.

## Limitaciones conocidas

- No hay cifrado por job con destruccion de clave (crypto-shredding).
- Un fallo de borrado queda registrado y se reintenta en el siguiente ciclo, pero no alerta por si solo.
