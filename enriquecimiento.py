"""
enriquecimiento.py
-------------------
Fase 3 del proyecto: enriquecimiento de indicadores de compromiso (IOC).

Diseño importante a tener en cuenta para la memoria:
Todas las IPs del conjunto de alertas (192.0.2.0/24) pertenecen al rango
TEST-NET-1 reservado por la IANA para documentación (RFC 5737) — es decir,
son IPs internas de la red simulada del centro, no direcciones públicas.
Esto es una decisión de diseño correcta (evita usar IPs reales de terceros),
pero tiene una consecuencia técnica real: una IP interna/no enrutable JAMÁS
va a tener "reputación" en VirusTotal, AbuseIPDB u OTX, porque esas
plataformas indexan direcciones públicas vistas en Internet.

Por eso este módulo combina dos fuentes de enriquecimiento, que es como lo
haría un SOC real:

1. Correlación interna (real, no simulada): cuántas alertas previas del
   mismo lote ya involucran esta IP como origen. Esto es exactamente lo
   que haría un SIEM/SOAR real con tráfico interno — no necesita ningún
   servicio externo.

2. Reputación de IOC externa (simulada aquí, con la MISMA forma de
   respuesta que tendría una llamada real a AbuseIPDB): queda aislada en
   una función separada (`consultar_reputacion_ip`) para que sea trivial
   sustituirla por una llamada real a la API si en algún momento se
   enriquecen IPs públicas (p. ej. el remitente externo de un correo de
   phishing).
"""

import json
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------
# 1. Reputación de IOC (simulada, misma forma que una respuesta real)
# ---------------------------------------------------------------------
# En un caso con IPs públicas, esta función haría una petición real a
# la API de AbuseIPDB (https://api.abuseipdb.com/api/v2/check) usando
# una API key. Aquí se simula la respuesta porque las IPs del proyecto
# son internas y no tendrían reputación pública real.
def consultar_reputacion_ip(ip: str) -> dict:
    """Devuelve una reputación simulada, con la misma forma que
    devolvería una consulta real a AbuseIPDB."""
    tabla_simulada = {
        # el host origen de todo el ataque acumula mala reputación
        # porque el propio SIEM ya lo asocia a comportamiento anómalo
        "192.0.2.41": {"abuseipdb_score": 62, "ip_reputation": "suspicious"},
        # el sistema clínico de destino: no es "malicioso", pero al
        # tratarse del activo protegido se marca para visibilidad
        "192.0.2.100": {"abuseipdb_score": 0, "ip_reputation": "internal_critical_asset"},
    }
    return tabla_simulada.get(ip, {"abuseipdb_score": 0, "ip_reputation": "clean"})


# ---------------------------------------------------------------------
# 2. Correlación interna (real): nº de alertas previas de la misma IP
# ---------------------------------------------------------------------
def enriquecer_alertas(alertas: list[dict]) -> list[dict]:
    """Recorre las alertas en orden cronológico y añade el bloque
    'enrichment' a cada una, combinando reputación (simulada) y
    correlación interna (real, calculada sobre el propio lote)."""

    alertas_ordenadas = sorted(alertas, key=lambda a: a["timestamp"])
    contador_por_ip: dict[str, int] = {}
    enriquecidas = []

    for alerta in alertas_ordenadas:
        ip_origen = alerta.get("source_ip")
        ip_destino = alerta.get("destination_ip")

        # correlación interna: cuántas veces se ha visto ya esta IP origen
        contador_por_ip[ip_origen] = contador_por_ip.get(ip_origen, 0) + 1
        ocurrencias_previas = contador_por_ip[ip_origen] - 1  # sin contar la actual

        reputacion_origen = consultar_reputacion_ip(ip_origen) if ip_origen else \
            {"abuseipdb_score": 0, "ip_reputation": "unknown"}
        reputacion_destino = consultar_reputacion_ip(ip_destino) if ip_destino else None

        alerta_enriquecida = dict(alerta)  # copia, no mutar el original
        alerta_enriquecida["enrichment"] = {
            "ioc_checked": True,
            "source_ip_reputation": reputacion_origen,
            "destination_ip_reputation": reputacion_destino,
            "internal_prior_occurrences_same_source_ip": ocurrencias_previas,
            "touches_clinical_zone": alerta.get("sistema_afectado") == "sistema_clinico",
        }
        enriquecidas.append(alerta_enriquecida)

    return enriquecidas


# ---------------------------------------------------------------------
# 3. Punto de entrada — ejecutar como script
# ---------------------------------------------------------------------
if __name__ == "__main__":
    entrada = Path(__file__).parent / "alertas_fase1_corregidas.json"
    salida = Path(__file__).parent / "alertas_fase3_enriquecidas.json"

    with open(entrada, encoding="utf-8") as f:
        alertas = json.load(f)

    alertas_enriquecidas = enriquecer_alertas(alertas)

    with open(salida, "w", encoding="utf-8") as f:
        json.dump(alertas_enriquecidas, f, ensure_ascii=False, indent=2)

    print(f"{len(alertas_enriquecidas)} alertas enriquecidas -> {salida.name}\n")

    # muestra rápida para verificar visualmente que tiene sentido
    for a in alertas_enriquecidas:
        e = a["enrichment"]
        print(
            f"{a['alert_id']:<12} src={a['source_ip']:<12} "
            f"ocurrencias_previas={e['internal_prior_occurrences_same_source_ip']}  "
            f"rep_origen={e['source_ip_reputation']['ip_reputation']:<12} "
            f"zona_clinica={e['touches_clinical_zone']}"
        )
