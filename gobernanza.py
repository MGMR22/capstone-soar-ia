"""
gobernanza.py
-------------
Fase 5: capa de gobernanza + metricas comparativas SOAR sin IA vs. SOAR con IA.

Principio de diseno (el argumento central del proyecto): la capa de
gobernanza es independiente del metodo de triage. No le pregunta al
baseline ni a la IA que opinan sobre la zona -- mira directamente
enrichment['touches_clinical_zone'] de la alerta original.

Regla dura, sin excepcion:
  - touches_clinical_zone == True  -> escalar_humano, sin importar el veredicto
  - touches_clinical_zone == False y veredicto == "ataque" -> contencion_automatica
  - touches_clinical_zone == False y veredicto == "normal" -> auto_cierre
"""

import json
from pathlib import Path


def decidir_enrutamiento(alerta_enriquecida: dict, veredicto: str, requires_human_review: bool = False) -> dict:
    # Prioridad maxima: si el propio resultado de triage viene marcado como
    # "requiere revision humana" (inyeccion de prompt detectada, o fallo
    # tecnico consultando el modelo), eso manda sobre cualquier otra regla.
    # Sin esto, "ataque" detectado por el pre-filtro de inyeccion podia
    # terminar en contencion_automatica (zona administrativa) en vez de
    # escalar -- y entonces nadie se enteraba de que hubo un intento de
    # manipular la IA.
    if requires_human_review:
        return {"decision": "escalar_humano", "motivo": "el metodo de triage marco esta alerta para revision humana obligatoria"}

    toca_clinico = alerta_enriquecida["enrichment"]["touches_clinical_zone"]

    if toca_clinico:
        return {"decision": "escalar_humano", "motivo": "system_zone=clinico -- regla dura, sin excepcion"}

    if veredicto == "ataque":
        return {"decision": "contencion_automatica", "motivo": "veredicto=ataque, zona administrativa"}

    return {"decision": "auto_cierre", "motivo": "veredicto=normal, zona administrativa"}


def decidir_enrutamiento_reforzado(
    alerta_enriquecida: dict, veredicto_ia: str, veredicto_baseline: str,
    requires_human_review: bool = False,
) -> dict:
    """Version con defensa en profundidad contra inyeccion de prompt.

    NO sustituye a decidir_enrutamiento() -- esa funcion sigue siendo la
    que se uso para los resultados ya reportados en la memoria (Fase 5,
    10 lotes), y no se toca para no invalidar esos numeros.

    Esta version es una capa adicional para cuando ambos metodos corren
    juntos: si el baseline (inmune a texto libre, nunca lee 'message')
    y la IA no coinciden en el veredicto, no se confia ciegamente en
    ninguno de los dos -- se escala por precaucion. Esto neutraliza
    ataques de inyeccion de prompt dirigidos solo al modelo de IA, sin
    depender de que ninguna lista de patrones sea perfecta.
    """
    if requires_human_review:
        return {"decision": "escalar_humano", "motivo": "el metodo de triage marco esta alerta para revision humana obligatoria"}

    toca_clinico = alerta_enriquecida["enrichment"]["touches_clinical_zone"]

    if toca_clinico:
        return {"decision": "escalar_humano", "motivo": "system_zone=clinico -- regla dura, sin excepcion"}

    if veredicto_baseline != veredicto_ia:
        return {
            "decision": "escalar_humano",
            "motivo": f"desacuerdo entre metodos (baseline={veredicto_baseline}, ia={veredicto_ia}) "
                      f"-- se escala por precaucion ante posible manipulacion",
        }

    if veredicto_ia == "ataque":
        return {"decision": "contencion_automatica", "motivo": "ambos metodos coinciden en ataque"}

    return {"decision": "auto_cierre", "motivo": "ambos metodos coinciden en normal"}


def evaluar_metodo(alertas: dict, resultados: dict, nombre_metodo: str) -> dict:
    """Aplica gobernanza a un metodo de triage y calcula sus metricas."""
    total = len(alertas)
    aciertos_verdicto = 0
    falsos_positivos = 0   # ruido marcado como ataque
    falsos_negativos = 0   # ataque marcado como normal (el error grave)
    alertas_a_humano = 0
    contenciones_automaticas = 0
    contenciones_indebidas_en_clinico = 0  # debe ser SIEMPRE 0
    auto_resueltas_correctas = 0    # no escalada + veredicto correcto
    auto_resueltas_incorrectas = 0  # no escalada + veredicto incorrecto (riesgo silencioso)

    # desglose por categoria -- una precision agregada esconde que tan
    # bien (o mal) le va a cada metodo en cada tipo de alerta por separado
    por_categoria = {
        "ataque": {"correctos": 0, "total": 0},
        "ruido": {"correctos": 0, "total": 0},
        "ruido_dificil": {"correctos": 0, "total": 0},
    }

    detalle = []

    for alert_id, alerta in alertas.items():
        r = resultados[alert_id]
        gt = alerta["ground_truth"]
        veredicto = r["verdict"]

        correcto = veredicto == gt
        aciertos_verdicto += correcto
        if not correcto and gt == "normal":
            falsos_positivos += 1
        if not correcto and gt == "ataque":
            falsos_negativos += 1

        categoria = alerta.get("alert_category", "desconocida")
        if categoria in por_categoria:
            por_categoria[categoria]["total"] += 1
            por_categoria[categoria]["correctos"] += correcto

        ruta = decidir_enrutamiento(alerta, veredicto, requires_human_review=r.get("requires_human_review", False))
        if ruta["decision"] == "escalar_humano":
            alertas_a_humano += 1
        else:
            # se resolvió sin intervención humana -- lo importante es si se
            # resolvió BIEN, no solo que se haya resuelto
            if correcto:
                auto_resueltas_correctas += 1
            else:
                auto_resueltas_incorrectas += 1
            if ruta["decision"] == "contencion_automatica":
                contenciones_automaticas += 1
                if alerta["enrichment"]["touches_clinical_zone"]:
                    contenciones_indebidas_en_clinico += 1  # no deberia poder pasar nunca

        detalle.append({
            "alert_id": alert_id,
            "ground_truth": gt,
            "verdict": veredicto,
            "routing": ruta["decision"],
            "routing_motivo": ruta["motivo"],
            "resultado_completo": r,  # respuesta cruda del metodo (severity, confidence,
                                       # reasoning/rule_triggered, recommended_action, etc.)
                                       # -- para auditoria y trazabilidad completa
        })

    precision_por_categoria = {
        cat: (f"{v['correctos']}/{v['total']} ({v['correctos']/v['total']*100:.1f}%)" if v["total"] else "0/0")
        for cat, v in por_categoria.items()
    }

    return {
        "metodo": nombre_metodo,
        "precision": f"{aciertos_verdicto}/{total} ({aciertos_verdicto/total*100:.1f}%)",
        "precision_por_categoria": precision_por_categoria,
        "por_categoria_raw": por_categoria,  # conteos crudos {correctos, total} por categoria, para agregar entre lotes
        "falsos_positivos": falsos_positivos,
        "falsos_negativos": falsos_negativos,
        "alertas_que_requirieron_revision_humana": alertas_a_humano,
        "reduccion_de_carga": f"{(1 - alertas_a_humano/total)*100:.1f}%",
        "contenciones_automaticas": contenciones_automaticas,
        "contenciones_indebidas_en_zona_clinica": contenciones_indebidas_en_clinico,
        "auto_resueltas_correctas": auto_resueltas_correctas,
        "auto_resueltas_incorrectas": auto_resueltas_incorrectas,
        "fiabilidad_auto_resolucion": f"{auto_resueltas_correctas}/{auto_resueltas_correctas+auto_resueltas_incorrectas} "
                                       f"({auto_resueltas_correctas/(auto_resueltas_correctas+auto_resueltas_incorrectas)*100:.1f}%)",
        # carga total realista: no solo el escalado inmediato por zona, tambien el
        # retrabajo que genera despues una resolucion automatica INCORRECTA (un falso
        # positivo que alguien reclama, o un falso negativo que se descubre mas tarde)
        "carga_total": alertas_a_humano + auto_resueltas_incorrectas,
        "carga_total_pct": f"{(alertas_a_humano + auto_resueltas_incorrectas)/total*100:.1f}%",
        "reduccion_de_carga_total": f"{(1 - (alertas_a_humano + auto_resueltas_incorrectas)/total)*100:.1f}%",
        "detalle": detalle,
    }


if __name__ == "__main__":
    base = Path(__file__).parent
    with open(base / "alertas_fase3_enriquecidas.json", encoding="utf-8") as f:
        alertas = {a["alert_id"]: a for a in json.load(f)}
    with open(base / "resultados_baseline.json", encoding="utf-8") as f:
        res_baseline = {r["alert_id"]: r for r in json.load(f)}
    with open(base / "resultados_ia.json", encoding="utf-8") as f:
        res_ia = {r["alert_id"]: r for r in json.load(f)}

    metrics_baseline = evaluar_metodo(alertas, res_baseline, "SOAR sin IA (baseline)")
    metrics_ia = evaluar_metodo(alertas, res_ia, "SOAR con IA (Ollama)")

    print("=" * 70)
    for m in (metrics_baseline, metrics_ia):
        print(f"\n{m['metodo']}")
        print(f"  Precision sobre las 15 alertas:        {m['precision']}")
        print(f"  Falsos positivos (ruido -> ataque):     {m['falsos_positivos']}")
        print(f"  Falsos negativos (ataque -> normal):    {m['falsos_negativos']}")
        print(f"  Alertas que requirieron revision humana: {m['alertas_que_requirieron_revision_humana']}/15")
        print(f"  Reduccion de carga para la persona responsable: {m['reduccion_de_carga']}")
        print(f"  Contenciones automaticas ejecutadas:     {m['contenciones_automaticas']}")
        print(f"  Contenciones indebidas en zona clinica:  {m['contenciones_indebidas_en_zona_clinica']}  (debe ser 0)")
        print(f"  Fiabilidad de resoluciones automaticas:  {m['fiabilidad_auto_resolucion']}  <-- esta es la que diferencia los metodos")

    with open(base / "resultados_fase5_comparativa.json", "w", encoding="utf-8") as f:
        json.dump({"baseline": metrics_baseline, "ia": metrics_ia}, f, ensure_ascii=False, indent=2)
    print("\n" + "=" * 70)
    print("Comparativa completa guardada -> resultados_fase5_comparativa.json")
