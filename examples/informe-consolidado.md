# Inventario criptográfico y plan de transición poscuántica

- Generado: 2026-12-06T19:54:29+00:00 (sslq 2.0.0)
- Perfil: `nist`
- Alcance: {"network_targets": 0, "exposure": "auto", "host": false, "paths": [], "efi": false, "firmware": [], "merged": [{"file": "escaneo-red-interna.json", "label": "red-interna", "generated": "2026-12-06T19:53:36+00:00", "profile": "nist", "scope": {"network_targets": 5, "exposure": "auto", "host": false, "paths": [], "efi": false, "firmware": []}}, {"file": "escaneo-srv-web01.json", "label": "srv-web01", "generated": "2026-12-06T19:54:29+00:00", "profile": "nist", "scope": {"network_targets": 0, "exposure": "auto", "host": true, "paths": ["etc", "home"], "efi": true, "firmware": ["firmware/bmc-acme-x1.bin"]}}]}

> Herramienta de apoyo al inventario. Los plazos y criterios proceden de las referencias citadas; verifique su vigencia y adapte la clasificación a la vida útil de sus datos (teorema de Mosca: X + Y > Z). La severidad la asigna sslq con criterio propio: no es una clasificación oficial de la NSA ni del NIST.

## Resumen ejecutivo

| CRÍTICO | ALTO | MEDIO | BAJO | INFO |
|---|---|---|---|---|
| 9 | 23 | 5 | 4 | 3 |

## Alineación con la NSA (2/12/2026)

### Paso 1 - Inventariar dependencias criptográficas

| Tipo | Número |
|---|---|
| ssh-service | 2 |
| tls-service | 3 |
| certificate | 6 |
| ssh-key | 6 |
| ssh-config | 1 |
| private-key | 1 |
| efi-cert | 1 |
| efi-hashes | 1 |
| firmware-cert | 2 |

#### Por origen del escaneo

| Origen | Exposición | Activos | CRÍTICO | ALTO | MEDIO |
|---|---|---|---|---|---|
| red-interna | interno | 8 | 3 | 11 | 2 |
| srv-web01 | host | 15 | 6 | 12 | 3 |

### Paso 2 - Evaluar el riesgo

32 CRÍTICO/ALTO, 5 MEDIO, 4 BAJO.

### Paso 3 - Priorizar e implementar

#### Inmediato (0-90 días)

**[CRÍTICO] Claves DSA** (1 activo afectado)

Motivo: DSA está retirado (FIPS 186-5) y es vulnerable a computación cuántica.

```
Sustituir inmediatamente (Ed25519/ECDSA P-384 como transición, o PQC).
```

- `home/deploy/.ssh/authorized_keys:2` (host) - Clave SSH autorizada: clave DSA

**[CRÍTICO] Claves RSA menores de 2048 bits (comprometidas)** (5 activos afectados)

Motivo: RSA < 2048 debe considerarse comprometido (RSA-1024 con ataques asistidos por IA en 2026).

```
Reemplazar de inmediato y revocar; no reutilizar la clave.
```

- `UEFI:db` (host) - Secure Boot db: RSA de 1024 bits
- `etc/ssl/acme/legacy-vpn.crt` (host) - Certificado en disco: RSA de 1024 bits
- `firmware/bmc-acme-x1.bin@0xc350` (host) - Certificado embebido en firmware: RSA de 1024 bits
- `home/deploy/.ssh/id_rsa` (host) - Clave SSH: RSA de 1024 bits
- `tls://legacy.acme.local:9444` (interno) - Certificado servidor: RSA de 1024 bits

**[CRÍTICO] KEX SSH débiles (SHA-1 / grupo 1024)** (2 activos afectados)

Motivo: diffie-hellman-group14-sha1, diffie-hellman-group1-sha1

```
Eliminar KEX con SHA-1 o grupo de 1024 bits.
```

- `etc/ssh/sshd_config` (host) - KEX SSH débiles
- `ssh://bastion.acme.local:2222` (interno) - KEX SSH débiles

**[CRÍTICO] Suites de cifrado débiles: ANON** (1 activo afectado)

Motivo: Suite aceptada 0x0034.

```
Eliminar las suites ANON de la configuración.
```

- `tls://legacy.acme.local:9444` (interno) - Cifrado débil aceptado: ANON

**[ALTO] Certificados caducados** (4 activos afectados)

Motivo: Caducó el 2026-12-06T11:17:55+00:00.

```
Renovar o retirar. En Secure Boot, aplicar las actualizaciones de certificados del fabricante/Microsoft antes de que fallen arranques o actualizaciones.
```

- `etc/ssl/acme/legacy-vpn.crt` (host) - Certificado en disco caducado (weak.local)
- `tls://legacy.acme.local:9444` (interno) - Certificado servidor caducado (weak.local)
- `UEFI:db` (host) - Secure Boot db caducado (weak.local)
- `firmware/bmc-acme-x1.bin@0xc350` (host) - Certificado embebido en firmware caducado (weak.local)

**[ALTO] ECC de 256 bits, EdDSA y otras claves clásicas: migrar cuanto antes** (5 activos afectados - deadline 2035-12-31)

Motivo: Más bits o ECC no resisten a Shor: solo compran tiempo frente al criptoanálisis clásico. Migrar cuanto antes; prohibido tras 2035.

```
Registrar en el plan de migración: identificar propietario, vida útil de los datos que protege y dependencias (CA emisora, clientes, HSM). Preparar la sustitución por ML-DSA (FIPS 204) o esquemas híbridos cuando la CA/PKI y los clientes lo soporten; en web pública, seguir la adopción de Merkle Tree Certificates.
```

- `etc/ssh/ssh_host_ed25519_key.pub:1` (host) - Clave SSH: Ed25519-256 (migrar cuanto antes)
- `etc/ssl/acme/shop.crt` (host) - Certificado en disco: EC P-256 (migrar cuanto antes)
- `home/deploy/.ssh/authorized_keys:1` (host) - Clave SSH autorizada: Ed25519-256 (migrar cuanto antes)
- `home/deploy/.ssh/id_ecdsa` (host) - Clave SSH: EC P-256 (migrar cuanto antes)
- `tls://shop.acme.local:9443` (interno) - Certificado raíz: EC P-256 (migrar cuanto antes)

**[ALTO] RSA-2048: migrar cuanto antes** (4 activos afectados - deadline 2030-12-31)

Motivo: Vulnerable a computación cuántica: migrar cuanto antes. Límite de NIST IR 8547: obsoleto tras 2030 y prohibido tras 2035.

```
Registrar en el plan de migración: identificar propietario, vida útil de los datos que protege y dependencias (CA emisora, clientes, HSM). Preparar la sustitución por ML-DSA (FIPS 204) o esquemas híbridos cuando la CA/PKI y los clientes lo soporten; en web pública, seguir la adopción de Merkle Tree Certificates.
```

- `etc/ssh/ssh_host_rsa_key` (host) - Clave SSH: RSA-2048 (migrar cuanto antes)
- `etc/ssl/acme/shop.crt` (host) - Certificado en disco: RSA-2048 (migrar cuanto antes)
- `etc/ssl/acme/shop.key` (host) - Clave en disco: RSA-2048 (migrar cuanto antes)
- `tls://shop.acme.local:9443` (interno) - Certificado servidor: RSA-2048 (migrar cuanto antes)

**[ALTO] Cifrados SSH débiles** (2 activos afectados)

Motivo: aes128-cbc

```
Usar chacha20-poly1305, aes256-gcm o aes-ctr.
```

- `etc/ssh/sshd_config` (host) - Cifrados SSH débiles
- `ssh://bastion.acme.local:2222` (interno) - Cifrados SSH débiles

**[ALTO] Claves de host SSH clásicas** (2 activos afectados)

```
Actualizar a OpenSSH >= 10.6 (o paquete equivalente del fabricante), generar una clave de host ssh-mldsa44-ed25519 y ofrecerla en HostKey / HostKeyAlgorithms.
Retirar las clásicas cuando todos los clientes la admitan.
```

- `ssh://bastion.acme.local:2222` (interno) - Claves de host SSH clásicas: rsa-sha2-512, ssh-rsa, ssh-ed25519. Vulnerables a computación cuántica; el riesgo es de suplantación futura, no retroactivo.
- `ssh://git.acme.local:2223` (interno) - Claves de host SSH clásicas: ssh-ed25519. Vulnerables a computación cuántica; el riesgo es de suplantación futura, no retroactivo.

**[ALTO] Algoritmos de host key SSH débiles** (2 activos afectados)

Motivo: ssh-dss (DSA) o ssh-rsa (firma RSA con SHA-1).

```
Usar rsa-sha2-512/256 o ssh-ed25519 y retirar ssh-dss/ssh-rsa.
```

- `etc/ssh/sshd_config` (host) - Algoritmo de host key débil: ssh-rsa
- `ssh://bastion.acme.local:2222` (interno) - Algoritmo de host key débil: ssh-rsa

**[ALTO] SSH sin intercambio de claves poscuántico** (2 activos afectados)

```
Actualizar a OpenSSH >= 9.9 (mlkem768x25519-sha256; por defecto desde 10.0) y priorizarlo:
  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
En equipos de red/appliances: solicitar al fabricante soporte de KEX poscuántico.
```

- `etc/ssh/sshd_config` (host) - SSH sin intercambio de claves poscuántico: La configuración fuerza solo KEX clásicos: sesiones SSH grabadas descifrables a futuro.
- `ssh://bastion.acme.local:2222` (interno) - SSH sin intercambio de claves poscuántico: El servidor ofrece solo KEX clásicos: sesiones SSH grabadas descifrables a futuro.

**[ALTO] TLS sin intercambio de claves poscuántico ('cosechar ahora, descifrar después')** (1 activo afectado)

Motivo: Grupos soportados: secp256r1, secp384r1, secp521r1, x25519, x448, ffdhe2048, ffdhe3072, ffdhe4096. El tráfico grabado hoy podrá descifrarse con un ordenador cuántico. Es la exposición corregible hoy.

```
Activar intercambio de claves híbrido ML-KEM. Requiere OpenSSL >= 3.5, BoringSSL o equivalente en el terminador TLS.
  nginx:   ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
  Apache:  SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
  HAProxy: ssl-default-bind-curves X25519MLKEM768:X25519:P-256
  CDN/WAF/balanceador/appliance: activar la opción PQC del fabricante o exigirla en la hoja de ruta.
Mantener X25519 como fallback para clientes antiguos.
```

- `tls://legacy.acme.local:9444` (interno) - Intercambio de claves solo clásico (vulnerable a 'cosechar ahora, descifrar después')

**[ALTO] TLS 1.0/1.1 habilitados** (1 activo afectado)

Motivo: TLS 1.0/1.1 están deprecados (RFC 8996).

```
Permitir solo TLS 1.2 y 1.3.
```

- `tls://legacy.acme.local:9444` (interno) - Protocolos obsoletos: TLSv1.0, TLSv1.1

**[ALTO] Intercambio de claves RSA estático (sin secreto hacia adelante)** (1 activo afectado)

Motivo: Suite aceptada 0x002F. Si la clave del certificado se rompe (cuántica o clásica), se descifra todo el tráfico grabado: máximo riesgo de 'cosechar ahora, descifrar después'.

```
Deshabilitar suites TLS_RSA_* y dejar solo (EC)DHE/TLS 1.3.
```

- `tls://legacy.acme.local:9444` (interno) - Intercambio de claves RSA estático (sin secreto perfecto hacia adelante)

**[MEDIO] MAC SSH débiles** (3 activos afectados)

```
En sshd_config (o en un fichero de sshd_config.d), retirar los MAC débiles y con SHA-1:
  MACs -hmac-md5*,hmac-ripemd*,*-96*,umac-64*,hmac-sha1*
Validar con 'sshd -t', recargar el servicio y comprobar antes de cerrar la sesión actual.
Los clientes muy antiguos pueden dejar de conectar.
```

- `etc/ssh/sshd_config` (host) - MAC SSH débiles: hmac-md5
- `ssh://bastion.acme.local:2222` (interno) - MAC SSH débiles: hmac-md5
- `ssh://git.acme.local:2223` (interno) - MAC SSH débiles: umac-64-etm@openssh.com, umac-64@openssh.com

#### Planificar: completar antes de 2030

**[ALTO] Raíces de confianza de firmware / Secure Boot con algoritmo clásico** (1 activo afectado)

Motivo: La NSA prioriza firmas de firmware y raíces de confianza en hardware: suelen no ser actualizables durante la vida útil del equipo.

```
Raíz de confianza de firmware con algoritmo clásico (prioridad NSA). Solicitar al fabricante su hoja de ruta de firma de firmware poscuántica (CNSA 2.0: LMS/XMSS según NIST SP 800-208, o ML-DSA-87), confirmar si las claves son actualizables en campo y planificar la sustitución del hardware que no lo permita. Exigir CNSA 2.0 en nuevas compras.
```

- `firmware/bmc-acme-x1.bin@0x1137a` (host) - Certificado embebido en firmware: EC P-256 (vulnerable a computación cuántica)

**[BAJO] SSH poscuántico sin ML-KEM (FIPS 203)** (1 activo afectado)

Motivo: sntrup761x25519-sha512@openssh.com: híbrido poscuántico, pero no es el estándar de NIST.

```
Actualizar a OpenSSH >= 9.9 (mlkem768x25519-sha256; por defecto desde 10.0) y priorizarlo:
  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
En equipos de red/appliances: solicitar al fabricante soporte de KEX poscuántico.
```

- `ssh://git.acme.local:2223` (interno) - SSH poscuántico sin ML-KEM (FIPS 203)

**[BAJO] MAC SSH con SHA-1** (3 activos afectados)

```
En sshd_config (o en un fichero de sshd_config.d), retirar los MAC débiles y con SHA-1:
  MACs -hmac-md5*,hmac-ripemd*,*-96*,umac-64*,hmac-sha1*
Validar con 'sshd -t', recargar el servicio y comprobar antes de cerrar la sesión actual.
Los clientes muy antiguos pueden dejar de conectar.
```

- `etc/ssh/sshd_config` (host) - MAC SSH con SHA-1: hmac-sha1
- `ssh://bastion.acme.local:2222` (interno) - MAC SSH con SHA-1: hmac-sha1
- `ssh://git.acme.local:2223` (interno) - MAC SSH con SHA-1: hmac-sha1, hmac-sha1-etm@openssh.com

## Detalle de hallazgos

| Severidad | Regla | Activo | Finding |
|---|---|---|---|
| CRÍTICO | KEY-DSA | `home/deploy/.ssh/authorized_keys:2` | Clave SSH autorizada: clave DSA |
| CRÍTICO | KEY-RSA-WEAK | `UEFI:db` | Secure Boot db: RSA de 1024 bits |
| CRÍTICO | KEY-RSA-WEAK | `etc/ssl/acme/legacy-vpn.crt` | Certificado en disco: RSA de 1024 bits |
| CRÍTICO | KEY-RSA-WEAK | `firmware/bmc-acme-x1.bin@0xc350` | Certificado embebido en firmware: RSA de 1024 bits |
| CRÍTICO | KEY-RSA-WEAK | `home/deploy/.ssh/id_rsa` | Clave SSH: RSA de 1024 bits |
| CRÍTICO | KEY-RSA-WEAK | `tls://legacy.acme.local:9444` | Certificado servidor: RSA de 1024 bits |
| CRÍTICO | SSH-KEX-WEAK | `etc/ssh/sshd_config` | KEX SSH débiles |
| CRÍTICO | SSH-KEX-WEAK | `ssh://bastion.acme.local:2222` | KEX SSH débiles |
| CRÍTICO | TLS-CIPHER-ANON | `tls://legacy.acme.local:9444` | Cifrado débil aceptado: ANON |
| ALTO | CERT-EXPIRED | `etc/ssl/acme/legacy-vpn.crt` | Certificado en disco caducado (weak.local) |
| ALTO | CERT-EXPIRED | `tls://legacy.acme.local:9444` | Certificado servidor caducado (weak.local) |
| ALTO | FW-ROT-CLASSICAL | `firmware/bmc-acme-x1.bin@0x1137a` | Certificado embebido en firmware: EC P-256 (vulnerable a computación cuántica) |
| ALTO | KEY-CLASSICAL-TRANSITIONAL | `etc/ssh/ssh_host_ed25519_key.pub:1` | Clave SSH: Ed25519-256 (migrar cuanto antes) |
| ALTO | KEY-CLASSICAL-TRANSITIONAL | `etc/ssl/acme/shop.crt` | Certificado en disco: EC P-256 (migrar cuanto antes) |
| ALTO | KEY-CLASSICAL-TRANSITIONAL | `home/deploy/.ssh/authorized_keys:1` | Clave SSH autorizada: Ed25519-256 (migrar cuanto antes) |
| ALTO | KEY-CLASSICAL-TRANSITIONAL | `home/deploy/.ssh/id_ecdsa` | Clave SSH: EC P-256 (migrar cuanto antes) |
| ALTO | KEY-CLASSICAL-TRANSITIONAL | `tls://shop.acme.local:9443` | Certificado raíz: EC P-256 (migrar cuanto antes) |
| ALTO | KEY-RSA-2048 | `etc/ssh/ssh_host_rsa_key` | Clave SSH: RSA-2048 (migrar cuanto antes) |
| ALTO | KEY-RSA-2048 | `etc/ssl/acme/shop.crt` | Certificado en disco: RSA-2048 (migrar cuanto antes) |
| ALTO | KEY-RSA-2048 | `etc/ssl/acme/shop.key` | Clave en disco: RSA-2048 (migrar cuanto antes) |
| ALTO | KEY-RSA-2048 | `tls://shop.acme.local:9443` | Certificado servidor: RSA-2048 (migrar cuanto antes) |
| ALTO | SSH-CIPHER-WEAK | `etc/ssh/sshd_config` | Cifrados SSH débiles |
| ALTO | SSH-CIPHER-WEAK | `ssh://bastion.acme.local:2222` | Cifrados SSH débiles |
| ALTO | SSH-HOSTKEY-CLASSICAL | `ssh://bastion.acme.local:2222` | Claves de host SSH clásicas |
| ALTO | SSH-HOSTKEY-CLASSICAL | `ssh://git.acme.local:2223` | Claves de host SSH clásicas |
| ALTO | SSH-HOSTKEY-WEAK | `etc/ssh/sshd_config` | Algoritmo de host key débil: ssh-rsa |
| ALTO | SSH-HOSTKEY-WEAK | `ssh://bastion.acme.local:2222` | Algoritmo de host key débil: ssh-rsa |
| ALTO | SSH-KEX-CLASSICAL | `etc/ssh/sshd_config` | SSH sin intercambio de claves poscuántico |
| ALTO | SSH-KEX-CLASSICAL | `ssh://bastion.acme.local:2222` | SSH sin intercambio de claves poscuántico |
| ALTO | TLS-KEX-CLASSICAL | `tls://legacy.acme.local:9444` | Intercambio de claves solo clásico (vulnerable a 'cosechar ahora, descifrar después') |
| ALTO | TLS-LEGACY | `tls://legacy.acme.local:9444` | Protocolos obsoletos: TLSv1.0, TLSv1.1 |
| ALTO | TLS-RSA-KEX | `tls://legacy.acme.local:9444` | Intercambio de claves RSA estático (sin secreto perfecto hacia adelante) |
| MEDIO | CERT-EXPIRED | `UEFI:db` | Secure Boot db caducado (weak.local) |
| MEDIO | CERT-EXPIRED | `firmware/bmc-acme-x1.bin@0xc350` | Certificado embebido en firmware caducado (weak.local) |
| MEDIO | SSH-MAC-WEAK | `etc/ssh/sshd_config` | MAC SSH débiles |
| MEDIO | SSH-MAC-WEAK | `ssh://bastion.acme.local:2222` | MAC SSH débiles |
| MEDIO | SSH-MAC-WEAK | `ssh://git.acme.local:2223` | MAC SSH débiles |
| BAJO | SSH-KEX-NOT-MLKEM | `ssh://git.acme.local:2223` | SSH poscuántico sin ML-KEM (FIPS 203) |
| BAJO | SSH-MAC-SHA1 | `etc/ssh/sshd_config` | MAC SSH con SHA-1 |
| BAJO | SSH-MAC-SHA1 | `ssh://bastion.acme.local:2222` | MAC SSH con SHA-1 |
| BAJO | SSH-MAC-SHA1 | `ssh://git.acme.local:2223` | MAC SSH con SHA-1 |
| INFO | SSH-KEX-PQC | `ssh://git.acme.local:2223` | SSH con KEX poscuántico: sntrup761x25519-sha512@openssh.com |
| INFO | TLS-KEX-PQC | `smtp+tls://mail.acme.local:2525` | Intercambio de claves poscuántico: X25519MLKEM768 |
| INFO | TLS-KEX-PQC | `tls://shop.acme.local:9443` | Intercambio de claves poscuántico: X25519MLKEM768 |

## Inventario

### Servicios de red

| Ubicación | Versiones | Grupos TLS 1.3 | KEX poscuántico |
|---|---|---|---|
| `ssh://git.acme.local:2223` | SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20 | sntrup761x25519-sha512@openssh.com, curve25519-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdh-sha2-nistp384, ecdh-sha2-nistp521, diffie-hellman-group-exchange-sha256, diffie-hellman-group16-sha512, diffie-hellman-group18-sha512, diffie-hellman-group14-sha256 | sntrup761x25519-sha512@openssh.com |
| `ssh://bastion.acme.local:2222` | SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20 | curve25519-sha256, diffie-hellman-group14-sha1, diffie-hellman-group1-sha1 | no |
| `tls://legacy.acme.local:9444` | TLSv1.0, TLSv1.1, TLSv1.2, TLSv1.3 | secp256r1, secp384r1, secp521r1, x25519, x448, ffdhe2048, ffdhe3072, ffdhe4096 | no |
| `tls://shop.acme.local:9443` | TLSv1.2, TLSv1.3 | secp256r1, secp384r1, secp521r1, x25519, x448, ffdhe2048, ffdhe3072, X25519MLKEM768 | X25519MLKEM768 |
| `smtp+tls://mail.acme.local:2525` | TLSv1.2, TLSv1.3 | secp256r1, secp384r1, secp521r1, x25519, x448, ffdhe2048, ffdhe3072, X25519MLKEM768 | X25519MLKEM768 |

### Certificados

| Sujeto | Emisor | Clave | Firma | Caduca | Ubicación |
|---|---|---|---|---|---|
| weak.local | weak.local | RSA-1024 | sha1WithRSAEncryption | 2026-12-06 | `tls://legacy.acme.local:9444` |
| localhost | Lab CA P256 | RSA-2048 | ecdsa-with-SHA256 | 2028-01-07 | `tls://shop.acme.local:9443` |
| Lab CA P256 | Lab CA P256 | EC P-256 | ecdsa-with-SHA256 | 2036-12-02 | `tls://shop.acme.local:9443` |
| localhost | Lab CA P256 | RSA-2048 | ecdsa-with-SHA256 | 2028-01-07 | `etc/ssl/acme/shop.crt` |
| Lab CA P256 | Lab CA P256 | EC P-256 | ecdsa-with-SHA256 | 2036-12-02 | `etc/ssl/acme/shop.crt` |
| weak.local | weak.local | RSA-1024 | sha1WithRSAEncryption | 2026-12-06 | `etc/ssl/acme/legacy-vpn.crt` |
| weak.local | weak.local | RSA-1024 | sha1WithRSAEncryption | 2026-12-06 | `UEFI:db` |
| weak.local | weak.local | RSA-1024 | sha1WithRSAEncryption | 2026-12-06 | `firmware/bmc-acme-x1.bin@0xc350` |
| Lab CA P256 | Lab CA P256 | EC P-256 | ecdsa-with-SHA256 | 2036-12-02 | `firmware/bmc-acme-x1.bin@0x1137a` |

### Claves

| Tipo | Clave | Ubicación |
|---|---|---|
| ssh-key | ssh-ed25519 256 | `etc/ssh/ssh_host_ed25519_key.pub:1` |
| ssh-key | ssh-rsa 2048 | `etc/ssh/ssh_host_rsa_key` |
| private-key | RSA 2048 | `etc/ssl/acme/shop.key` |
| ssh-key | ssh-rsa 1024 | `home/deploy/.ssh/id_rsa` |
| ssh-key | ecdsa-sha2-nistp256 256 | `home/deploy/.ssh/id_ecdsa` |
| ssh-key | ssh-ed25519 256 | `home/deploy/.ssh/authorized_keys:1` |
| ssh-key | ssh-dss 1024 | `home/deploy/.ssh/authorized_keys:2` |

## Cobertura y tareas fuera del alcance automático

| | |
|---|---|
| Servicios TLS (directo y STARTTLS) y SSH | Automático (red) |
| Certificados, claves y sshd_config en servidores | Automático (--host / colector Windows) |
| Claves de Secure Boot (PK/KEK/db) | Automático (--efi / colector Windows) |
| Certificados embebidos en imagenes de firmware | Heurístico (--firmware) |
| IPsec/IKEv2, OpenVPN, WireGuard, VPN propietarias | Manual: ike-scan, configuración y fabricante |
| Criptografia en código y binarios propios (CBOM de software) | Manual: SAST/cbomkit sobre repositorios |
| HSM, PKI interna, gestores de secretos, cifrado en reposo | Manual: exportar inventario de la PKI/HSM |
| Firma de código, S/MIME, DKIM, firma electrónica, JWT | Manual: revisar pipelines y servicios |
| Requisitos CNSA 2.0 en compras | Proceso: cláusulas contractuales |
| Preparación PQC de proveedores | Proceso: cuestionario y hoja de ruta por proveedor |
| Seguimiento y reporte continuo | Repetir el escaneo con --baseline y conservar los JSON |

## Referencias

- FIPS 203 ML-KEM / FIPS 204 ML-DSA / FIPS 205 SLH-DSA
- NIST IR 8547 - Transition to Post-Quantum Cryptography Standards
- NIST SP 800-208 - Stateful hash-based signatures (LMS/XMSS)
- NSA (2026-12-02) - NSA Advises Immediate Transition to Post-Quantum Cryptography
- NSA CNSA 2.0 - Commercial National Security Algorithm Suite 2.0
- OpenSSH release notes (10.6, 2026-10-06) - https://www.openssh.com/releasenotes.html
- RFC 7465 - Prohibiting RC4 Cipher Suites
- RFC 8996 - Deprecating TLS 1.0 and TLS 1.1
- RFC 9142 - Key Exchange Method Updates for SSH
- Segu-Info (2026-12-04) - Preparación para la transición a la criptografía poscuántica
