# Ejemplo de informe / Example report

Inventario ficticio de la empresa **ACME** generado contra un laboratorio local. Todos los nombres
(`*.acme.local`), certificados, claves y la imagen de firmware son de prueba; no contienen datos reales.

Fictitious inventory for **ACME**, generated against a local lab. All names, certificates, keys and
the firmware image are test material.

| Fichero | Contenido |
|---|---|
| [`informe-consolidado.html`](informe-consolidado.html) | Informe HTML consolidado (español). Descárgalo y ábrelo en el navegador |
| [`report-consolidated.en.html`](report-consolidated.en.html) | Same report in English |
| [`informe-consolidado.md`](informe-consolidado.md) | Mismo informe en Markdown (se ve directamente en GitHub) |
| [`informe-consolidado.json`](informe-consolidado.json) | Activos y hallazgos completos |
| [`cbom-consolidado.cdx.json`](cbom-consolidado.cdx.json) | CycloneDX 1.6 CBOM |
| [`escaneo-red-interna.json`](escaneo-red-interna.json) | Escaneo de red interna (entrada del `--merge`) |
| [`escaneo-srv-web01.json`](escaneo-srv-web01.json) | Escaneo de host: ficheros, `sshd_config`, Secure Boot `db` y firmware (entrada del `--merge`) |

## Vista previa

![Resumen, orígenes y plan de acción](../assets/example-report-plan.png)

![Inventario](../assets/example-report-inventory.png)

## Cómo se generó

```bash
# 1. Red interna: 2 webs TLS, SMTP con STARTTLS y 2 SSH
python3 sslq.py -f targets.txt --label red-interna -j escaneo-red-interna.json

# 2. Servidor: certificados y claves en disco, sshd_config, Secure Boot db e imagen de firmware del BMC
python3 sslq.py --host --path etc --path home --esl efi/db.esl \
  --firmware firmware/bmc-acme-x1.bin --label srv-web01 -j escaneo-srv-web01.json

# 3. Consolidación
python3 sslq.py --merge escaneo-red-interna.json escaneo-srv-web01.json \
  -j informe-consolidado.json --html informe-consolidado.html \
  --md informe-consolidado.md --cbom cbom-consolidado.cdx.json
```

`targets.txt`:

```
https://shop.acme.local:9443
legacy.acme.local:9444
smtp://mail.acme.local:2525
ssh://bastion.acme.local:2222
ssh://git.acme.local:2223
```

Los informes publicados se han reevaluado con las reglas actuales a partir de los datos guardados de
ese escaneo (sin volver a escanear), conservando sus fechas originales.

## Qué muestra

- `shop` y `mail` ya negocian **X25519MLKEM768**; `legacy` solo clásico, con TLS 1.0/1.1, suites
  anónimas, intercambio RSA estático y un certificado RSA-1024/SHA-1 caducado.
- `bastion` fuerza KEX clásico con SHA-1 y `ssh-rsa`; `git` usa `sntrup761x25519` (poscuántico).
- En el servidor: una clave DSA en `authorized_keys`, una clave RSA-1024 en `~/.ssh`, un
  `sshd_config` que impone KEX clásico, un certificado RSA-1024 en la base `db` de Secure Boot y dos
  certificados embebidos en el firmware del BMC (RSA-1024 y una CA ECDSA P-256 marcada como raíz de
  confianza clásica, la prioridad de la NSA).
- La CA interna usa ECDSA P-256 pero **no** genera el aviso de Chrome, porque es una CA privada.
