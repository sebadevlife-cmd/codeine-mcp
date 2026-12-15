# Codeine MCP · Continuidad del proyecto

## Punto de partida

Rama de trabajo `codex/cti-session-hud`. El commit [6b0b670](https://github.com/sebadevlife-cmd/codeine-mcp/commit/6b0b6702928dd4db098f4281aa44805ac96184f9) incorpora CTI y HUD sobre la versión 1.2.0. El desarrollo se hizo en una rama separada de `main`. El estado de la instalación Windows sigue pendiente de comprobar.

El objetivo es minimizar los tokens totales por tarea resuelta, la latencia local y el ruido en el contexto. Mantener el orden de registro determinista, las descripciones breves y la telemetría al final de cada resultado. Para preservar el prefijo reutilizable por el KV-cache, mantener los esquemas estables durante la sesión.

## Qué está implementado

- `src/codeine/app.py` registra 18 herramientas en FastMCP por stdio. A las 15 anteriores se suman `check_package_cti`, `scan_repo_iocs` y `sanitize_external_input`. DLP y revisión de parches se ejecutan internamente sin pedir llamadas adicionales al modelo.
- `hud.py` filtra las respuestas y añade una línea final `[CODEINE_HUD]`. El estado por sesión usa SQLite en memoria. La línea base aproxima cuatro caracteres o bytes por token. El texto enviado incluye el HUD y se cuenta con o200k_base, con estimación de respaldo. El formato limpio medido ronda 27 tokens. Separar la última línea antes de procesar JSON.
- `outbound.py` reutiliza la anonimización local con `CODEINE_ANON_KEY` o su archivo de clave. Los marcadores se reconstruyen en el símbolo original al reemplazarlo. También filtra la salida de `reveal_text` y neutraliza patrones de instrucciones externas.
- `guard.py` compara nodos Tree-sitter de Python, JS, TS y TSX antes de escribir. Las alertas CWE permiten revisión explícita con `acknowledge_risk=true`. La detección sintáctica tiene límites ante alias o flujos indirectos.
- `packages.py` y `cti_store.py` verifican dependencias directas, con caché SQLite de 24 horas. Las instalaciones reconocidas se bloquean ante verificaciones incompletas. Los manifiestos leídos con `read_lines` usan caché local salvo `CODEINE_CTI_MANIFEST_ONLINE=1`. Las consultas explícitas e instalaciones pueden enviar nombres y versiones a servicios públicos. Usar `CODEINE_CTI_OFFLINE=1` para CTI local.
- `iocs.py` analiza indicadores y scripts sin ejecutarlos. La lista local se carga con `codeine-setup --blocklist RUTA`. Sin lista, la cobertura es parcial. El README detalla límites y configuración.

## Evidencia y pendientes

En Linux con Python 3.12 pasaron 218 pruebas, incluidas las 180 originales. El handshake stdio confirmó 18 herramientas y el HUD acumulado. El instalador se probó dos veces en un directorio temporal sin duplicar la regla. Las consultas reales a npm, PyPI, OSV y CISA agotaron el tiempo de espera. Se usaron respuestas simuladas para los casos CTI. Quedan pendientes Windows, macOS y conectividad real con los proveedores, incluido crates.io.

## Próxima sesión en Windows

1. Abrí el clon local de Codeine. Revisá `git status --short --branch`, `git remote -v` y `git fetch origin`. Compará la rama local con `origin/codex/cti-session-hud`. Protegé cambios locales y usá un worktree separado si hace falta.
2. En la rama de trabajo, comprobá Python 3.11+, el entorno virtual y la configuración MCP existente. Instalá solo lo que falte con `python -m pip install -e ".[dev]"` en el entorno del proyecto. Ejecutá `python -m pytest -q` y repetí el smoke test stdio de `.github/workflows/ci.yml`.
3. Verificá proveedores con paquetes públicos de prueba, sin ejecutar instalaciones para el ensayo. Registrá resultados por proveedor y diferenciá fallos de red de hallazgos. Revisá la configuración local antes de aplicar cambios globales. El comando opcional `codeine-setup --agents --warm-tokenizer` prepara el proyecto y el vocabulario. `--claude` añade la regla al archivo personal de Claude.
4. Medí el coste actual antes de modificar la interfaz. Resumí resultados y la recomendación en este documento.

## Propuesta pendiente de evaluación

Comparar tres perfiles fijos al iniciar el servidor mediante una futura variable `CODEINE_TOOL_MODE`. Hoy se exponen las 18 herramientas. Los perfiles y el HUD abreviado siguen siendo propuestas.

| Perfil | Herramientas | Hipótesis |
|---|---:|---|
| full | 18 | Referencia y compatibilidad |
| compact | 8 | Agrupación por dominio con despacho local determinista |
| minimal | 3 | Explorar para modelos locales con contexto reducido |

En compact, agrupar mapa, esqueleto y búsquedas en `explore`, lecturas y contexto en `read`, impacto y esquemas en `analyze`. Conservar `patch`, `run` y `stats`. Agrupar anonimización en `privacy` y CTI explícita en `security`. Evitar un selector previo que requiera otra ronda del modelo.

Para el benchmark, usar las mismas tareas, modelo, repositorio y límites. Cubrir búsqueda y lectura de símbolos, parche con prueba, poda de logs y auditoría de paquetes. Medir esquemas serializados, tokens de argumentos, resultados y HUD, aciertos al primer intento, llamadas, reintentos, latencia y tasa de éxito. Separar caché fría y caliente cuando el cliente informe esos datos. Comparar tokens totales por tarea completada. Conservar el formato HUD actual y las protecciones hasta validar cualquier alternativa y revisar la compatibilidad con los clientes.

## Cómo continuar entre equipos

Al finalizar, actualizá este resumen junto con los cambios del proyecto. Compartí el commit en la rama de trabajo cuando esté autorizado. En el siguiente equipo, recuperá la rama actualizada y contrastá las notas con Git. Solo viajan los cambios publicados en GitHub.

## Integración Claude + Codex (14 de diciembre de 2026, sesión GitHub)

- `main` ya incorporaba la versión 1.2.0 de Claude mediante PR #1 (commit `3fc12e0`), con 15 herramientas y 180 pruebas. La rama `codex/cti-session-hud` partía directamente de ese `main`, por lo que la integración de CTI/HUD se puede hacer por fast-forward una vez validada. PR de revisión: **#2 (draft)**.
- Se incorporaron los arreglos del parche separado de Claude `a2a8e9e` de forma adaptada a v1.2.0: detección de apellidos compuestos, conservación de CRLF/LF mixtos y rechazo de edición de archivos no UTF-8. No aplicar el parche antiguo por `git am` sobre el código actualizado: colisiona con el editor quirúrgico extendido.
- Se corrigieron los defectos restantes reproducibles del benchmark: PERSON no consume la línea siguiente; EMAIL admite punto final; PHONE admite formato fijo 2-3-2-2 con +34; SECRET detecta prefijos DB_/POSTGRES_/MYSQL_ROOT_; read_symbol y symbol_context respetan Clase.método; _calls_for admite hasta 256 llamadas en lugar de 32. Los llamadores por atributo ya estaban soportados en v1.2.0; se añadió una regresión explícita para impact_graph. PERSON sin pista sigue siendo un límite deliberado documentado, por riesgo de falsos positivos.
- Suite de regresión ampliada de 218 a **238 casos**. Primer CI Linux/Python 3.12: 238 passed, y smoke stdio 18/18. La matriz Windows/macOS y otros Python deben estar en verde antes de mergear.
- Se añadió `scripts/benchmark_codeine.py` y la publicación de `codeine-benchmark` como artifact en CI. Benchmark sintético ejecutado en Ubuntu Python 3.12: 80 archivos/1.040 símbolos; indexación fría 161.393 ms, caliente 4.144 ms; esquemas 15 herramientas 1.887 tokens y 18 herramientas 2.146 (+259). Frente a lectura completa de referencias, repo_map 28.880 -> 1.847 tokens; read_symbol 361 -> 48; poda de logs 7.209 -> 142. **No equivale a coste real por tarea agéntica**.
- No se ha actualizado ningún clon ni instalación en Windows desde esta sesión: el acceso fue al repositorio remoto vía GitHub y CI, no al disco local. Antes de reinstalar revisar el estado y los cambios sin publicar en `C:\\Users\\Sebastian\\Desktop\\Codeine-mcp`, y no cerrar clientes MCP a la fuerza.
- Pendientes de aceptación: matriz CI completa, pruebas de conectividad real PyPI/npm/OSV/CISA/crates.io (sin ejecutar instalaciones), benchmark agéntico comparativo usando mismo cliente/modelo/tareas y métricas de prompt caching, comprobación local Windows de las 18 herramientas, merge PR #2 y reinstalación `pip install -e ".[dev]"` únicamente en la máquina destino.

## Verificaciones remotas adicionales (14 de diciembre de 2026)

- En GitHub Actions Ubuntu/Python 3.12 para commit `6e83c81`: **238 tests passed**, handshake MCP stdio con las 18 tools y benchmark reproducible ejecutados correctamente.
- Benchmark real adicional sobre **click 8.5.1**: 671 símbolos indexados en 184,167 ms en frío; `read_symbol("Group.invoke", "core.py")` resolvió la clase con 883 tokens de salida; `find_callers("invoke")` encontró 14 candidatos. Son candidatos, **no** comparación de precisión contra los 118 casos del benchmark previo de Claude, que requiere recuperar su conjunto de casos y criterios.
- Diagnóstico de conectividad en GitHub Actions: npm, PyPI, crates.io, OSV y CISA KEV respondieron `ok` usando paquetes de prueba públicos y sin instalaciones. Es verificación de endpoints, no prueba de detección de vulnerabilidades ni cobertura en Windows local.
- El benchmark agregó `surgical_patch` (10,033 ms mediana, 29 tokens devueltos frente a 1.208 de fuente de referencia). La poda de logs y demás comparaciones siguen siendo **proxies de texto**, no ahorro real por tarea del agente. La propuesta compact/minimal todavía no se implementó ni midió.
- Para cerrar: exigir que el **último** SHA del PR #2 pase las 12 combinaciones Windows/macOS/Linux × Python 3.11–3.14 antes del merge; revisar cualquier fallo CI. Después de merge, hacer `git fetch`, actualizar `main` y reinstalar en el Windows del usuario solo si su árbol local está limpio y puede liberar el ejecutable. El runner Windows de GitHub no equivale a su PC.

## Sesión Windows (15 de diciembre de 2026)

- Clon local real: `C:\Users\Usuario\Developer\codeine-mcp` (la ruta del handoff anterior no existe en esta máquina). Rama `codex/cti-session-hud`, commit de partida `061f988`, árbol limpio salvo dos notas sin publicar (`PENDIENTES-2026-12-03.md`, `PROMPT-deploy-agora-hetzner.md`), que se conservan.
- PR #2 sigue abierto y en borrador, `MERGEABLE`, `UNSTABLE`: 10 de 12 jobs en verde (todas las de Windows y Linux); los dos de macOS quedaron en cola sin runner. Consultar el estado real antes de fusionar.
- Suite local: **242 pruebas en verde** con Python 3.14.3 (antes 238). Smoke MCP real por stdio: 18 herramientas, HUD, contadores por sesión, DLP, CTI offline. Ver `scripts/smoke_stdio.py` (reescrito: la versión anterior apuntaba a rutas de otro usuario).
- Instalación: el `.exe` del proyecto está bloqueado por la sesión MCP de Antigravity (PID 19256, hijo de `language_server.exe`), así que `uv pip install -e .` falla con `WinError 32`. No se cerró ninguna aplicación. Se instaló la versión global con `uv tool install --from . codeine-mcp` (v1.2.0, `~/.local/bin`) y se registró en Codex (`codex mcp add codeine -- codeine-mcp`). El `.venv` del proyecto queda editable pero con metadatos 1.1.0 y sin `codeine-setup`: se arregla cerrando Antigravity un minuto y repitiendo el install.
- Corregido con pruebas de regresión: fuga del handle SQLite tras `surgical_patch` (bloqueaba `index.db` en Windows), indexador que seguía symlinks fuera del workspace, `initialize` que anunciaba la versión de `mcp` en vez de la de Codeine, y `scan_repo_iocs` que devolvía vacío (leído como "limpio") sin lista local.
- Benchmark: `benchmarks/BENCHMARK_REPORT.md`, `methodology.md`, `security-report.md`, `architecture-recommendation.md`. CTI en vivo desde Windows: npm, PyPI, crates.io, OSV y CISA responden. Piloto agéntico (3 tareas × 3 configuraciones, 9 ejecuciones, todas resueltas): el input no cacheado baja 37 %, pero el input total sube 1,81× porque el agente da 2× de turnos. Conclusión: atacar turnos, no esquemas; no adoptar router ni descubrimiento perezoso.
- Para el cliente Codex 0.178 hace falta `--trust --approve-for-me`: sin `--trust` la revisión automática bloquea toda llamada MCP y el benchmark mide solo el sobrecoste de esquemas.
- Pendiente: suite completa de 20 tareas × 3 configuraciones (autorización de coste solicitada en el informe), 2 jobs de macOS, merge del PR #2 y reinstalación del `.venv`.
