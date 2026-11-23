"""
batch_runner.py

Uso:
    python batch_runner.py
    python batch_runner.py --solo-baseline
"""

import json
import platform
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from generador_alertas import generar_lote
from enriquecimiento import enriquecer_alertas
from triage_baseline import triage_baseline
from gobernanza import evaluar_metodo


N_LOTES = 10
MAX_WORKERS_IA = 2


def obtener_info_modelo_ollama(modelo: str) -> dict:
    """Consulta a Ollama el digest/hash exacto y los detalles del modelo
    en uso -- para que la memoria pueda citar la version exacta evaluada,
    no solo el nombre (que puede apuntar a builds distintos con el tiempo)."""
    try:
        import requests
        resp = requests.post(
            "http://localhost:11434/api/show",
            json={"model": modelo},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        detalles = data.get("details", {})
        return {
            "modelo": modelo,
            "digest": data.get("digest", "no disponible")[:19],  # como en 'ollama list'
            "parametros": detalles.get("parameter_size", "no disponible"),
            "cuantizacion": detalles.get("quantization_level", "no disponible"),
            "familia": detalles.get("family", "no disponible"),
        }
    except Exception as e:
        return {
            "modelo": modelo,
            "digest": "no disponible",
            "nota": f"No se pudo consultar Ollama para capturar el digest exacto: {e}",
        }


def correr_lote_baseline(seed: int) -> dict:
    inicio = time.perf_counter()

    alertas = generar_lote(seed)
    alertas_enriquecidas = enriquecer_alertas(alertas)

    alertas_dict = {
        a["alert_id"]: a
        for a in alertas_enriquecidas
    }

    resultados = {
        a["alert_id"]: triage_baseline(a)
        for a in alertas_enriquecidas
    }

    metricas = evaluar_metodo(
        alertas_dict,
        resultados,
        "baseline"
    )

    tiempo = time.perf_counter() - inicio

    metricas["tiempo_total_segundos"] = round(tiempo, 3)
    metricas["tiempo_medio_alerta_segundos"] = round(
        tiempo / len(alertas_enriquecidas), 3
    )

    return metricas


def _procesar_alerta_ia(alerta: dict) -> tuple[str, dict]:
    from triage_ia import triage_ia

    return alerta["alert_id"], triage_ia(alerta)


def correr_lote_ia(seed: int) -> dict:
    inicio_total = time.perf_counter()

    alertas = generar_lote(seed)
    alertas_enriquecidas = enriquecer_alertas(alertas)

    alertas_dict = {
        a["alert_id"]: a
        for a in alertas_enriquecidas
    }

    inicio_ia = time.perf_counter()
    resultados = {}

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS_IA
    ) as executor:

        futuros = [
            executor.submit(_procesar_alerta_ia, alerta)
            for alerta in alertas_enriquecidas
        ]

        for futuro in as_completed(futuros):
            alert_id, resultado = futuro.result()
            resultados[alert_id] = resultado

    tiempo_ia = time.perf_counter() - inicio_ia
    tiempo_total = time.perf_counter() - inicio_total

    metricas = evaluar_metodo(
        alertas_dict,
        resultados,
        "ia"
    )

    metricas["tiempo_total_segundos"] = round(
        tiempo_total, 3
    )

    metricas["tiempo_ia_segundos"] = round(
        tiempo_ia, 3
    )

    metricas["tiempo_medio_alerta_segundos"] = round(
        tiempo_ia / len(alertas_enriquecidas), 3
    )

    metricas["alertas_por_segundo"] = round(
        len(alertas_enriquecidas) / tiempo_ia, 3
    )

    metricas["max_workers_ia"] = MAX_WORKERS_IA

    return metricas


def _pct(m):
    return float(
        m["precision"].split("(")[1].replace("%)", "")
    )


def agregar(metricas: list[dict], nombre: str) -> dict:
    precisiones = [_pct(m) for m in metricas]

    fiabilidades = [
        float(
            m["fiabilidad_auto_resolucion"]
            .split("(")[1]
            .replace("%)", "")
        )
        for m in metricas
    ]

    fallos_por_evento = {}

    for m in metricas:
        for d in m["detalle"]:
            if d["verdict"] != d["ground_truth"]:
                alert_id = d["alert_id"]
                fallos_por_evento[alert_id] = (
                    fallos_por_evento.get(alert_id, 0) + 1
                )

    tiempos_totales = [
        m["tiempo_total_segundos"]
        for m in metricas
    ]

    tiempos_ia = [
        m["tiempo_ia_segundos"]
        for m in metricas
        if "tiempo_ia_segundos" in m
    ]

    tiempos_medio = [
        m["tiempo_medio_alerta_segundos"]
        for m in metricas
    ]

    # sumar conteos crudos por categoria a traves de todos los lotes (mas
    # correcto estadisticamente que promediar porcentajes de muestras chicas)
    categorias_sumadas = {"ataque": {"correctos": 0, "total": 0},
                           "ruido": {"correctos": 0, "total": 0},
                           "ruido_dificil": {"correctos": 0, "total": 0}}
    for m in metricas:
        for cat, v in m.get("por_categoria_raw", {}).items():
            categorias_sumadas[cat]["correctos"] += v["correctos"]
            categorias_sumadas[cat]["total"] += v["total"]

    precision_por_categoria_agregada = {
        cat: (f"{v['correctos']}/{v['total']} ({v['correctos']/v['total']*100:.1f}%)" if v["total"] else "0/0")
        for cat, v in categorias_sumadas.items()
    }

    resultado = {
        "metodo": nombre,
        "n_lotes": len(metricas),
        "n_alertas_totales": sum(
            len(m["detalle"]) for m in metricas
        ),
        "precision_media": f"{statistics.mean(precisiones):.1f}%",
        "precision_por_categoria": precision_por_categoria_agregada,
        "precision_min": f"{min(precisiones):.1f}%",
        "precision_max": f"{max(precisiones):.1f}%",
        "precision_desv_std": f"{statistics.pstdev(precisiones):.2f}",
        "fiabilidad_auto_resolucion_media": (
            f"{statistics.mean(fiabilidades):.1f}%"
        ),
        "fiabilidad_auto_resolucion_min": (
            f"{min(fiabilidades):.1f}%"
        ),
        "total_falsos_negativos": sum(
            m["falsos_negativos"] for m in metricas
        ),
        "total_contenciones_indebidas_zona_clinica": sum(
            m["contenciones_indebidas_en_zona_clinica"]
            for m in metricas
        ),
        "total_carga_real": sum(
            m["carga_total"] for m in metricas
        ),
        "reduccion_de_carga_total_pct": (
            f"{(
                1
                - sum(m["carga_total"] for m in metricas)
                / sum(len(m["detalle"]) for m in metricas)
            ) * 100:.1f}%"
        ),
        "fallos_por_alert_id": dict(
            sorted(
                fallos_por_evento.items(),
                key=lambda kv: -kv[1]
            )
        ),
        "tiempo_total_medio_segundos": round(
            statistics.mean(tiempos_totales), 3
        ),
        "tiempo_total_min_segundos": round(
            min(tiempos_totales), 3
        ),
        "tiempo_total_max_segundos": round(
            max(tiempos_totales), 3
        ),
        "tiempo_medio_por_alerta_segundos": round(
            statistics.mean(tiempos_medio), 3
        ),
    }

    if tiempos_ia:
        resultado["tiempo_ia_medio_segundos"] = round(
            statistics.mean(tiempos_ia), 3
        )

        resultado["throughput_medio_alertas_por_segundo"] = round(
            statistics.mean(
                m["alertas_por_segundo"]
                for m in metricas
            ),
            3
        )

        resultado["max_workers_ia"] = MAX_WORKERS_IA

    return resultado


if __name__ == "__main__":
    solo_baseline = "--solo-baseline" in sys.argv

    tam_lote = len(generar_lote(0))

    print(
        f"Corriendo {N_LOTES} lotes "
        f"({N_LOTES * tam_lote} alertas totales, "
        f"{tam_lote} por lote)..."
    )

    if not solo_baseline:
        print(
            f"IA: {MAX_WORKERS_IA} workers paralelos"
        )

    print()

    metricas_baseline = []
    metricas_ia = []

    for seed in range(N_LOTES):
        mb = correr_lote_baseline(seed)
        metricas_baseline.append(mb)

        print(
            f"  Lote {seed}: "
            f"baseline {mb['precision']} "
            f"({mb['tiempo_total_segundos']}s)",
            end=""
        )

        if not solo_baseline:
            mia = correr_lote_ia(seed)
            metricas_ia.append(mia)

            print(
                f"  |  IA {mia['precision']} "
                f"({mia['tiempo_ia_segundos']}s)"
            )
        else:
            print()

    print("\n" + "=" * 70)

    resumen_baseline = agregar(
        metricas_baseline,
        "SOAR sin IA (baseline)"
    )

    print(
        f"\n{resumen_baseline['metodo']} -- "
        f"{resumen_baseline['n_lotes']} lotes, "
        f"{resumen_baseline['n_alertas_totales']} alertas"
    )

    print(
        f"  Precision media: {resumen_baseline['precision_media']} "
        f"(min {resumen_baseline['precision_min']}, "
        f"max {resumen_baseline['precision_max']}, "
        f"desv.std {resumen_baseline['precision_desv_std']})"
    )

    print(
        f"  Fiabilidad de auto-resolucion media: "
        f"{resumen_baseline['fiabilidad_auto_resolucion_media']} "
        f"(min {resumen_baseline['fiabilidad_auto_resolucion_min']})"
    )

    print(
        f"  Falsos negativos totales: "
        f"{resumen_baseline['total_falsos_negativos']} "
        f"de {resumen_baseline['n_alertas_totales']}"
    )

    print(
        f"  Contenciones indebidas en zona clinica: "
        f"{resumen_baseline['total_contenciones_indebidas_zona_clinica']}"
    )

    print(
        f"  Fallos por alert_id: "
        f"{resumen_baseline['fallos_por_alert_id']}"
    )

    print(
        f"  Carga TOTAL real: "
        f"{resumen_baseline['total_carga_real']}/"
        f"{resumen_baseline['n_alertas_totales']} "
        f"({resumen_baseline['reduccion_de_carga_total_pct']} "
        f"de reduccion)"
    )

    print(
        f"  Tiempo medio por lote: "
        f"{resumen_baseline['tiempo_total_medio_segundos']}s"
    )

    resultado_final = {
        "metadata": {
            "fecha_ejecucion": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "python_version": sys.version.split()[0],
            "plataforma": platform.platform(),
            "n_lotes": N_LOTES,
            "modelo_ia": obtener_info_modelo_ollama("llama3.2:3b") if not solo_baseline else None,
        },
        "baseline": resumen_baseline
    }

    if not solo_baseline:
        resumen_ia = agregar(
            metricas_ia,
            "SOAR con IA (Ollama)"
        )

        print(
            f"\n{resumen_ia['metodo']} -- "
            f"{resumen_ia['n_lotes']} lotes, "
            f"{resumen_ia['n_alertas_totales']} alertas"
        )

        print(
            f"  Precision media: {resumen_ia['precision_media']} "
            f"(min {resumen_ia['precision_min']}, "
            f"max {resumen_ia['precision_max']}, "
            f"desv.std {resumen_ia['precision_desv_std']})"
        )

        print(
            f"  Fiabilidad de auto-resolucion media: "
            f"{resumen_ia['fiabilidad_auto_resolucion_media']} "
            f"(min {resumen_ia['fiabilidad_auto_resolucion_min']})"
        )

        print(
            f"  Falsos negativos totales: "
            f"{resumen_ia['total_falsos_negativos']} "
            f"de {resumen_ia['n_alertas_totales']}"
        )

        print(
            f"  Contenciones indebidas en zona clinica: "
            f"{resumen_ia['total_contenciones_indebidas_zona_clinica']}"
        )

        print(
            f"  Fallos por alert_id: "
            f"{resumen_ia['fallos_por_alert_id']}"
        )

        print(
            f"  Carga TOTAL real: "
            f"{resumen_ia['total_carga_real']}/"
            f"{resumen_ia['n_alertas_totales']} "
            f"({resumen_ia['reduccion_de_carga_total_pct']} "
            f"de reduccion)"
        )

        print(
            f"  Tiempo IA medio por lote: "
            f"{resumen_ia['tiempo_ia_medio_segundos']}s"
        )

        print(
            f"  Tiempo medio por alerta: "
            f"{resumen_ia['tiempo_medio_por_alerta_segundos']}s"
        )

        print(
            f"  Throughput: "
            f"{resumen_ia['throughput_medio_alertas_por_segundo']} "
            f"alertas/s"
        )

        print(
            f"  Workers IA: "
            f"{resumen_ia['max_workers_ia']}"
        )

        resultado_final["ia"] = resumen_ia

    salida = (
        Path(__file__).parent
        / "resultados_multi_lote.json"
    )

    with open(salida, "w", encoding="utf-8") as f:
        json.dump(
            resultado_final,
            f,
            ensure_ascii=False,
            indent=2
        )

    # Resultados detallados por alerta (respuesta completa de cada metodo,
    # lote por lote) -- para auditoria y trazabilidad total. No se muestra
    # por consola por ser muy extenso, pero queda guardado en disco.
    detalle_completo = {
        "baseline": [m["detalle"] for m in metricas_baseline],
    }
    if not solo_baseline:
        detalle_completo["ia"] = [m["detalle"] for m in metricas_ia]

    salida_detalle = Path(__file__).parent / "resultados_detallados.json"
    with open(salida_detalle, "w", encoding="utf-8") as f:
        json.dump(detalle_completo, f, ensure_ascii=False, indent=2)
    print(f"Detalle completo por alerta guardado -> {salida_detalle.name}")

    print(
        f"\nGuardado -> {salida.name}"
    )