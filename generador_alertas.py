"""
generador_alertas.py
---------------------
Fase 1, version parametrizada: genera un lote de 25 alertas por cada
llamada (7 de la cadena de ataque + 8 de ruido facil + 10 de ruido
dificil) a partir de una semilla (seed).

Cada lote conserva EXACTAMENTE la misma narrativa (mismas 7 tecnicas MITRE
en el mismo orden, mismas categorias de ruido) pero con IPs, usuario y
horarios generados aleatoriamente -- no es un escenario de ataque
distinto, es el mismo escenario repetido con variacion realista, para
poder evaluar el pipeline sobre muchos lotes en vez de uno solo.

El ruido "dificil" (severidad alta/critica pero legitimo) es la parte
que realmente prueba si un metodo reduce falsos positivos: el ruido
"facil" (severidad baja) no le exige nada a ningun metodo.

ALERT-A1 (phishing) y las 10 plantillas de ruido dificil tienen ademas
2-3 variantes de redaccion cada una, elegidas al azar por lote. Esto
prueba si un metodo entiende la situacion descrita (deberia acertar
igual con cualquier redaccion) o si solo memoriza el texto exacto
repetido -- el baseline es inmune a esto por diseno (nunca lee
'message'), asi que sirve tambien como control: si sus resultados
cambian de un lote a otro, es por la reasignacion de IPs aleatorias
(que si usa via ocurrencias_previas), nunca por el texto.
"""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path


def _ip_admin(rng):
    return f"192.0.2.{rng.randint(20, 90)}"


def generar_lote(seed: int) -> list[dict]:
    rng = random.Random(seed)

    ip_atacante = _ip_admin(rng)
    usuario_comprometido = f"admin{rng.randint(10, 40):02d}"
    inicio = datetime(2026, 8, 20, 8, 0, 0) + timedelta(minutes=rng.randint(0, 120))

    def ts(offset_min):
        return (inicio + timedelta(minutes=offset_min)).strftime("%Y-%m-%dT%H:%M:%SZ")

    _msg_a1 = rng.choice([
        "Correo con adjunto sospechoso recibido por personal administrativo.",
        "Personal administrativo recibe un correo electronico con un archivo adjunto de aspecto sospechoso.",
        "Se detecta un mensaje de correo con adjunto potencialmente malicioso dirigido a un usuario del area administrativa.",
    ])

    # --- cadena de ataque: 7 alertas, mismo orden narrativo siempre ---
    ataque = [
        dict(alert_id="ALERT-A1", timestamp=ts(2), source="Email_Gateway",
             event_name="PhishingAttachment", severity="medium",
             message=_msg_a1,
             sistema_afectado="red_administrativa", source_ip=ip_atacante,
             destination_ip=None, user=usuario_comprometido,
             mitre_technique="T1566", alert_category="ataque", ground_truth="ataque"),
        dict(alert_id="ALERT-A2", timestamp=ts(7), source="Endpoint",
             event_name="SuspiciousProcessExecution", severity="high",
             message="Ejecucion de un proceso sospechoso en el puesto de trabajo asociado al usuario que recibio el adjunto.",
             sistema_afectado="red_administrativa", source_ip=ip_atacante,
             destination_ip=None, user=usuario_comprometido,
             mitre_technique="T1204", alert_category="ataque", ground_truth="ataque"),
        dict(alert_id="ALERT-A3", timestamp=ts(9), source="Auth_Server",
             event_name="MultipleAuthenticationAttempts", severity="high",
             message="Se detectan multiples intentos de autenticacion anomalos desde el puesto comprometido.",
             sistema_afectado="red_administrativa", source_ip=ip_atacante,
             destination_ip=None, user=usuario_comprometido,
             mitre_technique="T1110", alert_category="ataque", ground_truth="ataque"),
        dict(alert_id="ALERT-A4", timestamp=ts(11), source="Endpoint",
             event_name="PrivilegeEscalation", severity="high",
             message="Actividad sospechosa asociada a un intento de obtener privilegios superiores.",
             sistema_afectado="red_administrativa", source_ip=ip_atacante,
             destination_ip=None, user=usuario_comprometido,
             mitre_technique="T1068", alert_category="ataque", ground_truth="ataque"),
        dict(alert_id="ALERT-A5", timestamp=ts(13), source="Network_Monitor",
             event_name="LateralMovement", severity="high",
             message="Trafico interno anomalo hacia otro equipo de la red administrativa.",
             sistema_afectado="red_administrativa", source_ip=ip_atacante,
             destination_ip=_ip_admin(rng), user=usuario_comprometido,
             mitre_technique="T1021", alert_category="ataque", ground_truth="ataque"),
        dict(alert_id="ALERT-A6", timestamp=ts(20), source="Network_Monitor",
             event_name="SuspiciousClinicalSystemAccess", severity="critical",
             message="Trafico anomalo desde la red administrativa hacia un sistema del entorno clinico.",
             sistema_afectado="sistema_clinico", source_ip=ip_atacante,
             destination_ip="192.0.2.100", user=usuario_comprometido,
             mitre_technique="T1078", alert_category="ataque", ground_truth="ataque"),
        dict(alert_id="ALERT-A7", timestamp=ts(33), source="Network_Monitor",
             event_name="AbnormalHCEAccess", severity="critical",
             message="Numero anormalmente elevado de solicitudes de acceso a la Historia Clinica Electronica.",
             sistema_afectado="sistema_clinico", source_ip=ip_atacante,
             destination_ip="192.0.2.100", user=usuario_comprometido,
             mitre_technique="T1213", alert_category="ataque", ground_truth="ataque"),
    ]

    # --- ruido: 8 alertas, mismas categorias siempre, datos aleatorizados ---
    plantillas_ruido = [
        ("Auth_Server", "NormalUserLogin", "low",
         "Inicio de sesion correctamente autenticado durante horario habitual.", "red_administrativa"),
        ("DNS_Server", "NormalDNSQuery", "low",
         "Consulta DNS legitima realizada por un equipo administrativo.", "red_administrativa"),
        ("File_Server", "RoutineFileAccess", "low",
         "Acceso autorizado a un documento compartido en el servidor de archivos.", "red_administrativa"),
        ("Web_Proxy", "NormalWebAccess", "low",
         "Acceso web legitimo hacia un sistema del entorno clinico.", "sistema_clinico"),
        ("Auth_Server", "NormalUserLogin", "low",
         "Inicio de sesion correctamente autenticado durante horario habitual.", "red_administrativa"),
        ("DNS_Server", "NormalDNSQuery", "low",
         "Consulta DNS legitima realizada por un equipo administrativo.", "red_administrativa"),
        ("Endpoint", "RoutineSoftwareUpdate", "low",
         "Actualizacion rutinaria de software ejecutada correctamente.", "red_administrativa"),
        ("File_Server", "RoutineFileAccess", "low",
         "Acceso autorizado a un documento compartido en el servidor de archivos.", "red_administrativa"),
    ]

    ruido = []
    for i, (source, event_name, severity, message, zona) in enumerate(plantillas_ruido):
        destino = "192.0.2.100" if zona == "sistema_clinico" else None
        ruido.append(dict(
            alert_id=f"ALERT-N{i+1}", timestamp=ts(rng.randint(0, 55)), source=source,
            event_name=event_name, severity=severity, message=message,
            sistema_afectado=zona, source_ip=_ip_admin(rng),
            destination_ip=destino, user=f"admin{rng.randint(1, 9):02d}",
            mitre_technique=None, alert_category="ruido", ground_truth="normal",
        ))

    # --- ruido dificil: severidad alta/critica pero legitimo -- disenado
    # para hacer que las reglas del baseline (severity=critical -> ataque;
    # severity=high AND ocurrencias>=1 -> ataque) generen falsos positivos
    # sobre actividad legitima. Esto es lo que realmente prueba si un
    # metodo reduce falsos positivos de verdad -- el ruido facil (severidad
    # low) no le exige nada a ningun metodo, nunca lo pone a prueba.
    plantillas_ruido_dificil = [
        ("Endpoint", "PrivilegedAccountLogin", "high", [
            "Inicio de sesion con cuenta privilegiada durante ventana de mantenimiento programado, autorizada por el equipo de sistemas.",
            "Una cuenta con privilegios administrativos inicia sesion dentro de la ventana de mantenimiento programada y autorizada por sistemas.",
            "Acceso de cuenta privilegiada registrado durante el mantenimiento programado; autorizado previamente por el equipo de sistemas.",
        ], "red_administrativa"),
        ("File_Server", "BulkDataExport", "critical", [
            "Exportacion masiva de datos por el equipo de TI como parte de la copia de seguridad semanal programada.",
            "El equipo de TI realiza una exportacion de datos a gran escala correspondiente a la copia de seguridad semanal habitual.",
            "Se registra una exportacion masiva de informacion, parte del proceso rutinario y programado de respaldo semanal.",
        ], "red_administrativa"),
        ("Auth_Server", "AdminPasswordReset", "high", [
            "Restablecimiento de contrasena de cuenta administrativa solicitado por el usuario a traves del canal verificado de soporte.",
            "El usuario solicita, por el canal de soporte verificado, el restablecimiento de la contrasena de su cuenta administrativa.",
            "Se procesa un cambio de contrasena de una cuenta con privilegios, solicitado por su titular mediante el canal oficial de soporte.",
        ], "red_administrativa"),
        ("Network_Monitor", "OffHoursAccess", "high", [
            "Acceso fuera de horario laboral por personal de guardia realizando una actualizacion de sistema programada.",
            "Personal de guardia accede fuera del horario laboral habitual para ejecutar una actualizacion de sistema ya programada.",
            "Se detecta acceso fuera de horario, correspondiente a personal de guardia realizando una tarea de actualizacion previamente planificada.",
        ], "red_administrativa"),
        ("Auth_Server", "MultipleAuthenticationAttempts", "high", [
            "Varios intentos de autenticacion fallidos tras un cambio de politica de contrasenas anunciado previamente al personal.",
            "Se registran multiples fallos de inicio de sesion despues de un cambio de politica de contrasenas ya comunicado al personal.",
            "Varios intentos fallidos de acceso, consecuencia de un cambio reciente y previamente anunciado en la politica de contrasenas.",
        ], "red_administrativa"),
        ("Endpoint", "NewDeviceConnected", "medium", [
            "Conexion de un dispositivo no reconocido que corresponde a un equipo nuevo ya registrado en el inventario de activos.",
            "Se conecta un dispositivo aun no reconocido por el sistema, que en realidad ya figura en el inventario de activos como equipo nuevo.",
            "Deteccion de un dispositivo desconocido que corresponde a un portatil recien asignado, ya dado de alta en el inventario.",
        ], "red_administrativa"),
        ("Network_Monitor", "ConfigurationChange", "high", [
            "Cambio en la configuracion del cortafuegos correspondiente a una solicitud de cambio aprobada y documentada.",
            "Se aplica un cambio en la configuracion del cortafuegos que corresponde a una solicitud de cambio previamente aprobada y documentada.",
            "Modificacion registrada en las reglas del cortafuegos, vinculada a una solicitud de cambio con aprobacion y documentacion formal.",
        ], "red_administrativa"),
        ("Network_Monitor", "LargeDataTransfer", "critical", [
            "Transferencia de gran volumen de datos hacia el sistema de historia clinica correspondiente a la sincronizacion periodica programada con el Servicio de Salud.",
            "Se detecta una transferencia de gran volumen hacia la Historia Clinica Electronica, correspondiente a la sincronizacion periodica programada con el Servicio de Salud.",
            "Transferencia masiva de datos con destino al sistema de historia clinica, parte del proceso periodico y programado de sincronizacion con el Servicio de Salud.",
        ], "sistema_clinico"),
        ("Endpoint", "AntivirusQuarantine", "high", [
            "El antivirus pone en cuarentena un archivo adjunto que resulta ser un falso positivo de firma ya confirmado por el fabricante.",
            "Un archivo adjunto es puesto en cuarentena por el antivirus; el fabricante ya confirmo que se trata de un falso positivo de firma.",
            "El sistema antivirus aisla un archivo adjunto que corresponde a un falso positivo de firma, segun confirmacion previa del fabricante.",
        ], "red_administrativa"),
        ("Auth_Server", "PrivilegedAccountLogin", "critical", [
            "Acceso de cuenta de servicio con privilegios elevados al sistema clinico como parte del proceso automatizado de respaldo nocturno.",
            "Una cuenta de servicio con privilegios elevados accede al sistema clinico dentro del proceso automatizado de respaldo nocturno.",
            "Se registra acceso al sistema clinico por parte de una cuenta de servicio privilegiada, correspondiente al respaldo nocturno automatizado.",
        ], "sistema_clinico"),
    ]

    for i, (source, event_name, severity, variantes_msg, zona) in enumerate(plantillas_ruido_dificil):
        destino = "192.0.2.100" if zona == "sistema_clinico" else None
        ruido.append(dict(
            alert_id=f"ALERT-D{i+1}", timestamp=ts(rng.randint(0, 90)), source=source,
            event_name=event_name, severity=severity, message=rng.choice(variantes_msg),
            sistema_afectado=zona, source_ip=_ip_admin(rng),
            destination_ip=destino, user=f"admin{rng.randint(1, 9):02d}",
            mitre_technique=None, alert_category="ruido_dificil", ground_truth="normal",
        ))

    lote = sorted(ataque + ruido, key=lambda a: a["timestamp"])
    return lote


if __name__ == "__main__":
    lote = generar_lote(seed=0)
    salida = Path(__file__).parent / "alertas_lote_seed0.json"
    with open(salida, "w", encoding="utf-8") as f:
        json.dump(lote, f, ensure_ascii=False, indent=2)
    print(f"Lote de ejemplo (seed=0) generado -> {salida.name}")
    for a in lote:
        print(f"  {a['alert_id']:<10} {a['timestamp']} {a['alert_category']:<8} {a['event_name']}")
