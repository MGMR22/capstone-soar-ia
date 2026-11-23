# SOAR con IA — Centro de Salud Ribera Sur

Capstone del Máster en Ciberseguridad (Immune). Pipeline de triage de alertas
que compara un enfoque de reglas estáticas (baseline, sin IA) frente a un
modelo de IA local (Ollama), con una capa de gobernanza que nunca permite
contención automática sobre sistemas clínicos.

## Requisitos

- **Python 3.10 o superior** (probado en 3.12 y 3.14)
- **Ollama** instalado y corriendo en local, con el modelo `llama3.2:3b` descargado
  ```bash
  ollama pull llama3.2:3b
  ```
- **Un entorno virtual (.env)**
- Dependencias de Python:
  ```bash
  pip install -r requirements.txt
  ```

## Estructura del proyecto

| Archivo | Qué hace |
|---|---|
| `generador_alertas.py` | Genera lotes de 25 alertas (7 de una cadena de ataque + 18 de ruido) a partir de una semilla, con variantes de redacción |
| `enriquecimiento.py` | Añade contexto a cada alerta (reputación simulada, correlación de IPs repetidas, si toca zona clínica) |
| `triage_baseline.py` | Ruta A: clasificación por reglas estáticas (severidad + correlación) |
| `triage_ia.py` | Ruta B: clasificación con IA local (Ollama), con defensa contra inyección de prompt |
| `gobernanza.py` | Decide contención automática / escalado a humano / auto-cierre; calcula métricas |
| `batch_runner.py` | Ejecuta los 10 lotes oficiales (250 alertas), agrega estadísticas, mide tiempos |
| `dashboard.py` | Interfaz visual (Streamlit): monitoreo en vivo, comparativa y red-teaming |
| `red_teaming.py` | Pruebas de resiliencia frente a inyección de prompt (consola) |

## Cómo ejecutar

```bash
# Experimento oficial completo (requiere Ollama corriendo)
python batch_runner.py

# Solo el baseline, sin necesitar Ollama (útil para verificar rápido)
python batch_runner.py --solo-baseline

# Pruebas de inyección de prompt
python red_teaming.py

# Dashboard visual (En el caso que la variable USAR_CARPETA_RESULTADOS ponerla a false para utilizar los resultados que acabas de generar)

streamlit run dashboard.py
```

## Archivos que se generan al ejecutar

- `resultados_multi_lote.json` — métricas agregadas de los 10 lotes, con metadata (versión de Python, digest exacto del modelo de Ollama, fecha de ejecución)
- `resultados_detallados.json` — resultado completo de cada alerta individual, en cada lote, para ambos métodos (auditoría total, incluye el razonamiento crudo de la IA)

## Nota sobre integridad de los datos enviados a la IA

`triage_ia.py` usa una **lista cerrada de campos permitidos** (allowlist) para
construir lo que se le envía al modelo — nunca una lista de exclusión. Se
excluyen deliberadamente `ground_truth`, `alert_category`, `alert_id` y
`mitre_technique`: los primeros tres son artefactos del generador de pruebas
sin equivalente en una alerta real, y los cuatro, verificado empíricamente,
correlacionan al 100% con la respuesta correcta en este dataset — dejarlos
pasar permitiría que un clasificador trivial (que no razona sobre nada)
acertara sin esfuerzo. Este diseño fue corregido tras una revisión de
integridad de datos.
