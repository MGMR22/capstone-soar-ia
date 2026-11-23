"""
triage_baseline.py
-------------------
Fase 4, Ruta A: triage por reglas estáticas (sin IA).

Diseño deliberado: estas reglas son las que usaría un SOAR tradicional
real — umbrales de severidad + correlación interna (repetición de la
misma IP). NO están ajustadas para que "pierdan" frente a la IA; son
simples porque un baseline tradicional real es simple. Si aciertan
mucho, se dice tal cual en la memoria. Si fallan en algo, también.
"""

import json
from pathlib import Path


def triage_baseline(alerta: dict) -> dict:
    """Clasifica una alerta ya enriquecida usando reglas fijas.
    No usa ningún modelo de IA -- solo condicionales sobre severidad
    y correlación interna (número de alertas previas de la misma IP).

    Nota de diseño: la versión inicial también usaba una "reputación de
    IP" simulada, pero esa reputación estaba fijada a una IP concreta y
    dejaba de tener sentido en cuanto se aleatorizaban las IPs por lote
    (ver batch_runner.py). Se elimina esa condición: las únicas señales
    que un baseline real podría usar de forma generalizable son la
    severidad reportada por el SIEM y la correlación interna (cuántas
    veces se ha visto ya esta IP en el lote)."""

    severity = alerta["severity"]
    ocurrencias_previas = alerta["enrichment"]["internal_prior_occurrences_same_source_ip"]

    if severity == "critical":
        return _resultado(severity, "ataque", "severity=critical")

    if severity == "high" and ocurrencias_previas >= 1:
        return _resultado(severity, "ataque", "severity=high AND ocurrencias_previas>=1 (IP repetida)")

    if severity in ("low", "medium"):
        return _resultado(severity, "normal", "severity<=medium, sin otra coincidencia")

    return _resultado(severity, "normal", "sin regla que coincida, por defecto normal")


def _resultado(severity, verdict, regla):
    return {"severity": severity, "verdict": verdict, "rule_triggered": regla}


if __name__ == "__main__":
    entrada = Path(__file__).parent / "alertas_fase3_enriquecidas.json"
    salida = Path(__file__).parent / "resultados_baseline.json"

    with open(entrada, encoding="utf-8") as f:
        alertas = json.load(f)

    aciertos = 0
    resultados = []
    print(f"{'alert_id':<12} {'ground_truth':<14} {'baseline':<10} {'regla'}")
    print("-" * 90)
    for a in alertas:
        resultado = triage_baseline(a)
        correcto = resultado["verdict"] == a["ground_truth"]
        aciertos += correcto
        marca = "OK" if correcto else "FALLO"
        print(f"{a['alert_id']:<12} {a['ground_truth']:<14} {resultado['verdict']:<10} "
              f"[{marca}] {resultado['rule_triggered']}")
        resultados.append({"alert_id": a["alert_id"], **resultado})

    print("-" * 90)
    print(f"Precisión baseline: {aciertos}/{len(alertas)} ({aciertos/len(alertas)*100:.1f}%)")

    with open(salida, "w", encoding="utf-8") as f:
        json.dump(resultados, f, ensure_ascii=False, indent=2)
    print(f"\nResultados guardados -> {salida.name}")
