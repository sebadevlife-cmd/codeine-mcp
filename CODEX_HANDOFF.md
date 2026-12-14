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
