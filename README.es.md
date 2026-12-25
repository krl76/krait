<div align="center">

# Krait

**Antivirus Open-Source Multiplataforma, Detector de Criptomineros Ocultos y Optimizador de Recursos del SO**

*Detección local de amenazas impulsada por Rust, YARA-X, heurística estática de binarios, trampa de inactividad (Idle-Trap) y control honesto de recursos para Windows, macOS y Linux.*

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-0f172a.svg)](#soporte-multiplataforma)
[![Built with Rust](https://img.shields.io/badge/Core-Rust-dea584.svg)](ARCHITECTURE.md)
[![UI Tauri 2](https://img.shields.io/badge/Desktop-Tauri%202%20%2B%20React-24c8db.svg)](ARCHITECTURE.md)
[![Engine YARA-X](https://img.shields.io/badge/Engine-YARA--X-10b981.svg)](#cómo-detecta-amenazas-krait)
[![Status](https://img.shields.io/badge/Status-Desarrollo%20Activo-f59e0b.svg)](#hoja-de-ruta)

[English](README.md) · [Русский](README.ru.md) · **Español** · [简体中文](README.zh-CN.md)

[Arquitectura](ARCHITECTURE.md) · [Motor de Detección](#cómo-detecta-amenazas-krait) · [Defensa Anti-Mineros](#diseñado-para-atrapar-criptomineros-ocultos) · [Optimización del SO](#higiene-y-optimización-honesta-del-so) · [Contribuir](CONTRIBUTING.md)

</div>

---

## ¿Por qué Krait?

El malware moderno —especialmente los **criptomineros sigilosos**, infostealers y scripts persistentes— está diseñado para evadir herramientas tradicionales:

* Los mineros detectan el **Administrador de tareas**, **Process Hacker** o el **Monitor de actividad**, bajando el uso de CPU/GPU a `0%` en el instante en que los abres.
* Esperan a que estés **inactivo (AFK)** para abusar de tu CPU/GPU, se protegen mediante pares de procesos *watchdog*, alteran el archivo `hosts` y añaden exclusiones en el antivirus del sistema.
* Al mismo tiempo, muchos antivirus comerciales ralentizan tu PC con telemetría y anuncios, mientras que los "limpiadores de registro" prometen magia falsa.

**Krait** ofrece una alternativa real: un **motor local ultrarrápido en Rust** con una interfaz de escritorio ligera en **Tauri 2** que **detecta amenazas ocultas y te da control transparente sobre los procesos que consumen recursos**, sin subir tus archivos a la nube por defecto.

---

## Características Principales

### Escaneo Completo del Sistema contra Malware
* **Motor Multicapa:** Combina hashes SHA-256 (filtro Bloom + `redb` con MalwareBazaar), reglas **YARA-X** compiladas (YARA Forge + reglas anti-mineros de Krait), heurística estática **PE / ELF / Mach-O** (`goblin`), análisis de scripts ofuscados e integración opcional con **ClamAV**.
* **Escaneos Completos Rápidos:** Caché de archivos limpios, triaje por *magic bytes*, verificación de firmas digitales del SO y control de E/S (I/O throttling) para no ralentizar el equipo.
* **Puntuación Explicable (`0–100`):** Sin cajas negras. Cada alerta detalla *exactamente* qué reglas, entropía, importaciones, picos en inactividad o conexiones la activaron.
* **Cuarentena Cifrada:** Aísla amenazas en un directorio protegido sin permisos de ejecución y cifrado con **ChaCha20-Poly1305**, con restauración o eliminación segura en un clic.

### Diseñado para Atrapar Criptomineros Ocultos
* **Correlacionador Idle-Trap (Trampa de Inactividad):** Un demonio silencioso (`kraitd`) mantiene un búfer circular de 24 horas correlacionando `user_idle` con CPU, GPU y red por proceso. Si un proceso dispara el consumo cuando estás AFK y cae a `0%` al mover el ratón o abrir un monitor, **su propio intento de ocultarse lo delata**.
* **Identidad Camaleón y Sin Ventanas:** El servicio en segundo plano no abre ventanas (`< 1%` CPU) y el modo *Portable Rescue* puede ejecutarse con un nombre de proceso aleatorio para evitar listas negras de malware.
* **Detección de Procesos "Dormidos":** Escanea la memoria **RAM** de procesos activos con **YARA-X**, supervisa la carga de **GPU**, detecta suplantación de procesos del sistema y compara sockets TCP con pools Stratum conocidos.
* **Remediación Atómica de Watchdogs:** Congela (`Suspend` / `SIGSTOP`) toda la cadena de procesos al mismo tiempo → elimina persistencia (Programador de tareas, **WMI**, Registro, `LaunchAgents`, `systemd`, `cron`) → envía binarios a cuarentena → finaliza procesos → audita `hosts` y exclusiones de Defender.

### Higiene y Optimización Honesta del SO
* **Cazador de Procesos "Vampiro":** Separa claramente las **amenazas** de los **consumidores legítimos de recursos** (fugas de RAM, apps Electron colgadas, procesos de desarrollo olvidados, escrituras constantes en SSD).
* **Congelar y Modo Eco:** Suspende apps pesadas en segundo plano sin cerrar tus pestañas o reduce su prioridad de CPU/disco (`EcoQoS`, `taskpolicy`, `nice`/`cgroups`).
* **Auditor de Inicio y Persistencia:** Vista unificada y reversible de todo lo que arranca con el SO. Wave 1 muestra **origen de ruta**, **metadatos explícitamente no verificados** e impacto estimado; Wave 2 añade verificación criptográfica de firmas y puntuación de **riesgo de seguridad**.
* **Limpiador Seguro de Cachés, Archivos Antiguos y Duplicados:** Vista previa de temporales, volcados, cachés de navegadores (nunca contraseñas, cookies ni historial) y cachés dev autodetectadas (`cargo`, `npm`, `pip`, `brew`, `Xcode DerivedData`, `Gradle`, Docker con casilla explícita), más buscador de archivos antiguos/grandes basado en `mtime` con mapa de disco y detector exacto de duplicados en 3 fases (papelera por defecto, eliminación permanente secundaria con confirmación y resumen de limpieza). *Cero trucos peligrosos del registro.*
* **Salud de Hardware y Energía:** Resumen de unidades, inspección **S.M.A.R.T.** bajo demanda (`krait-elevate` cuando hace falta), escritores intensivos en disco, salud/ciclos de batería y bloqueos de suspensión.
* **Cero Segundo Plano por Defecto + Elevación Puntual:** Al cerrar la ventana, Krait se cierra por completo (`0%` CPU/RAM). Las acciones de administrador de Wave 1 usan el asistente puntual `krait-elevate`. El servicio continuo (`kraitd`) será estrictamente opcional en Wave 3.
* **NetWatch, Privacidad y Desinstalador Limpio (Wave 2–3):** Download & USB Guard (Wave 2), y en Wave 3: NetWatch opcional, auditoría de proxy/DNS/DoH/CA raíz, línea temporal de 24h, alertas de cámara/micrófono y portapapeles, desinstalador limpio de restos y perfiles (`Standard`, `AFK Guard`, `Focus / Game Mode`).

### Privacidad y Soporte Multilingüe
* **100% Local-First y Cero Telemetría:** Ningún dato sale de tu equipo salvo consultas opcionales *solo por hash* (MalwareBazaar / VirusTotal API).
* **Actualizaciones Firmadas (Ed25519):** Verificación criptográfica de reglas y bases de hashes.
* **4 Idiomas Nativos:** **Inglés**, **Ruso**, **Español** y **Chino Simplificado** en la app y la CLI.

---

## Cómo Detecta Amenazas Krait

```mermaid
flowchart LR
    A["Archivo / Proceso / RAM"] --> B["1. Base SHA-256\n(Bloom + redb)"]
    B --> C["2. Motor YARA-X\n(YARA Forge + Anti-Miner)"]
    C --> D["3. Heurística Estática\n(PE/ELF/Mach-O Entropía e Imports)"]
    D --> E["4. Análisis de Scripts\ny Argumentos"]
    E --> F["5. Idle-Trap, GPU\ny Señales NetWatch"]
    F --> G["6. Firmas del SO y\nControl de Falsos Positivos"]
    G --> H["Veredicto Explicable\n0–29 Limpio • 30–64 Sospechoso • 65–100 Malicioso"]
```

Consulta la especificación completa en **[ARCHITECTURE.md](ARCHITECTURE.md)**.

---

## Soporte Multiplataforma

| Plataforma | Arquitectura | Capacidades Nativas |
| :--- | :--- | :--- |
| **Windows 10 / 11** | `x86_64`, `ARM64` | Telemetría ETW, `WinVerifyTrust`, `ReadProcessMemory`, auditoría WMI/Registro/Tareas, exclusiones Defender, `EcoQoS` y suspensión |
| **macOS 13+** | Apple Silicon (`ARM64`), Intel (`x86_64`) | `libproc`, `FSEvents`, `SecStaticCodeCheckValidity`, auditoría `LaunchAgents`/`LaunchDaemons`, `taskpolicy` y `SIGSTOP` |
| **Linux** | `x86_64`, `ARM64` | `/proc`, `fanotify`/`inotify`, `netlink`, auditoría `systemd`/`cron`/`ld.so.preload`, `nice`/`cgroups`, verificación `dpkg`/`rpm` |

---

## Uso de CLI (Wave 1–3B Activas)

> Krait está en desarrollo activo (ver [Hoja de Ruta](#hoja-de-ruta-3-olas-verticales)). Los comandos de Wave 1, Wave 2, Wave 3A y Wave 3B ya están disponibles:

```bash
# Wave 1: Vista previa de cachés seguras (dry-run por defecto)
krait clean --preview

# Wave 1: Archivos antiguos/grandes o duplicados exactos
krait disk --stale
krait disk --duplicates

# Wave 1: Procesos, inicio y salud de discos/batería
krait processes
krait startup list
krait health

# Wave 2: Escaneo AV completo, inspección profunda de procesos/RAM, cuarentena y reglas firmadas
krait scan --full
krait processes --deep
krait quarantine list
krait rules status

# Wave 3A: Guardia opcional en segundo plano, Chameleon Rescue, línea temporal de 24h y auditoría del SO
krait daemon status
krait rescue --chameleon
krait timeline --hours 24
krait audit --system

# Wave 3B: NetWatch local, auditoría de red, indicadores de privacidad y vista previa de restos de apps
krait netwatch
krait audit --network
krait privacy
krait leftovers
```

---

## Hoja de Ruta (3 Olas Verticales)

- [x] Especificación de arquitectura y diseño para usuarios cotidianos ([ARCHITECTURE.md](ARCHITECTURE.md))
- [x] Documentación multilingüe, repositorio y gobernanza `.grace/` (`en`, `ru`, `es`, `zh-CN`)
- [x] **Wave 1 — App de Escritorio de Higiene y CLI (0% en segundo plano):** Workspace Rust, `krait-common`, `krait-platform` (Windows 10/11, macOS 13+ con IOKit/TCC, Linux), asistente puntual `krait-elevate`, limpiador de cachés / archivos antiguos / duplicados + mapa de disco, Freeze/Eco-Throttle, inicio reversible (origen + metadatos sin verificar), S.M.A.R.T./batería/bloqueos de suspensión, UI Tauri 2 + React, `krait-cli` y workflows divididos `ci.yml`/`release.yml` (instaladores sin firmar / ad-hoc, ID `io.github.krl76.krait`)
- [x] **Wave 2 — Antivirus y Protección contra Amenazas:** Motor de 6 capas `krait-engine` (`redb` + Bloom + `goblin` + `yara-x`), verificación criptográfica de firmas del SO, actualizador firmado con Ed25519, cuarentena ChaCha20-Poly1305, escaneo RAM con YARA-X, Download & USB Guard y consulta opcional solo por hash
- [x] **Wave 3A — Guardia en Segundo Plano Opcional (`kraitd`), Anti-Mineros y Remediación Atómica:** `kraitd` opcional (`DaemonMode::Off` por defecto) + `krait-ipc` con ACL local, Chameleon Rescue CLI, línea temporal de 24h y telemetría GPU, correlacionador Idle-Trap, remediación atómica estricta en 5 pasos para watchdogs, auditoría y reparación segura de alteraciones del SO (`hosts`, Defender, Gatekeeper/SIP, `ld.so.preload`) y perfiles inteligentes (`Standard`, `AFK Guard`, `Focus / Game Mode`)
- [x] **Wave 3B — Red, Privacidad y Desinstalador Limpio:** NetWatch local con detección de pools Stratum/minería, auditoría de alteraciones de red (proxy manual, DNS personalizado, CA raíz de usuario, puertos expuestos `0.0.0.0`), Privacy & Clipper Guard (indicadores de cámara/micrófono, guardia opcional del portapapeles sin registro, vigilancia opcional de carpetas sensibles) y desinstalador limpio (restos huérfanos e inspector de huella por app con papelera por defecto)

---

## Licencia

Distribuido bajo la licencia **[Apache License, Version 2.0](LICENSE)**.
Para contribuir o reportar vulnerabilidades, consulta **[CONTRIBUTING.md](CONTRIBUTING.md)** y **[SECURITY.md](SECURITY.md)**.
