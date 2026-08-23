import json
from pathlib import Path


# Localizamos la carpeta data del proyecto
DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Archivo donde guardaremos las alertas
OUTPUT_FILE = DATA_DIR / "alertas.json"


def guardar_alertas(alertas):
    """Guarda las alertas en formato JSON."""

    with open(OUTPUT_FILE, "w", encoding="utf-8") as archivo:
        json.dump(alertas, archivo, indent=4, ensure_ascii=False)

    print(f"Se han guardado {len(alertas)} alertas.")
    print(f"Archivo generado: {OUTPUT_FILE}")


if __name__ == "__main__":

    # Por ahora utilizamos una alerta de prueba
    alertas = [
  {
    "alert_id": "ALERT-001",
    "timestamp": "2026-08-20T08:02:26Z",
    "source": "Auth_Server",
    "event_name": "NormalUserLogin",
    "severity": "low",
    "message": "Inicio de sesión correctamente autenticado de un usuario administrativo desde un puesto de trabajo interno de la clínica autorizado durante su horario habitual.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.55",
    "destination_ip": None,
    "user": "admin01",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  },
  {
    "alert_id": "ALERT-002",
    "timestamp": "2026-08-20T08:14:00Z",
    "source": "Email_Gateway",
    "event_name": "PhishingAttachment",
    "severity": "medium",
    "message": "Correo con adjunto sospechoso recibido por personal administrativo.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.41",
    "destination_ip": None,
    "user": "admin22",
    "mitre_technique": "T1566",
    "alert_category": "ataque",
    "ground_truth": "ataque"
  },
  {
    "alert_id": "ALERT-003",
    "timestamp": "2026-08-20T08:19:22Z",
    "source": "Endpoint",
    "event_name": "SuspiciousProcessExecution",
    "severity": "high",
    "message": "Ejecución de un proceso sospechoso en el puesto de trabajo interno de la clínica asociado al usuario que recibió el correo con el adjunto.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.41",
    "destination_ip": None,
    "user": "admin22",
    "mitre_technique": "T1204",
    "alert_category": "ataque",
    "ground_truth": "ataque"
  },
  {
    "alert_id": "ALERT-004",
    "timestamp": "2026-08-20T08:22:00Z",
    "source": "DNS_Server",
    "event_name": "NormalDNSQuery",
    "severity": "low",
    "message": "Consulta DNS legítima realizada por un equipo administrativo para resolver un dominio utilizado habitualmente por la clinica.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.35",
    "destination_ip": None,
    "user": "admin04",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  },
  {
    "alert_id": "ALERT-005",
    "timestamp": "2026-08-20T08:24:10Z",
    "source": "Auth_Server",
    "event_name": "MultipleAuthenticationAttempts",
    "severity": "high",
    "message": "Se detectan múltiples intentos de autenticación anómalos al usuario desde un puesto de trabajo interno de la clínica.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.41",
    "destination_ip": None,
    "user": "admin22",
    "mitre_technique": "T1110",
    "alert_category": "ataque",
    "ground_truth": "ataque"
  },
  {
    "alert_id": "ALERT-006",
    "timestamp": "2026-08-20T08:26:30Z",
    "source": "Endpoint",
    "event_name": "PrivilegeEscalation",
    "severity": "high",
    "message": "Se detecta actividad sospechosa asociada a un intento de obtener privilegios superiores en un puesto de trabajo interno de la clínica.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.41",
    "destination_ip": None,
    "user": "admin22",
    "mitre_technique": "T1068",
    "alert_category": "ataque",
    "ground_truth": "ataque"
  },
  {
    "alert_id": "ALERT-007",
    "timestamp": "2026-08-20T08:30:50Z",
    "source": "File_Server",
    "event_name": "RoutineFileAccess",
    "severity": "low",
    "message": "Usuario administrativo accede a un documento compartido autorizado en el servidor de archivos de la clínica.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.47",
    "destination_ip": None,
    "user": "admin07",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  },
  {
    "alert_id": "ALERT-008",
    "timestamp": "2026-08-20T08:32:35Z",
    "source": "Network_Monitor",
    "event_name": "LateralMovement",
    "severity": "high",
    "message": "Se detecta tráfico interno anómalo desde un puesto de trabajo interno de la clínica hacia otro equipo de la red administrativa.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.41",
    "destination_ip": "192.0.2.60",
    "user": "admin22",
    "mitre_technique": "T1021",
    "alert_category": "ataque",
    "ground_truth": "ataque"
  },
  {
    "alert_id": "ALERT-009",
    "timestamp": "2026-08-20T08:35:00Z",
    "source": "Web_Proxy",
    "event_name": "NormalWebAccess",
    "severity": "low",
    "message": "Acceso web legítimo realizado por un usuario administrativo hacia un sistema perteneciente al entorno clínico.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.53",
    "destination_ip": None,
    "user": "admin09",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  },
  {
    "alert_id": "ALERT-010",
    "timestamp": "2026-08-20T08:42:00Z",
    "source": "Network_Monitor",
    "event_name": "SuspiciousClinicalSystemAccess",
    "severity": "critical",
    "message": "Se detecta tráfico anómalo desde la red administrativa hacia un sistema perteneciente al entorno clínico.",
    "sistema_afectado": "sistema_clinico",
    "source_ip": "192.0.2.41",
    "destination_ip": "192.0.2.100",
    "user": "admin22",
    "mitre_technique": "T1078",
    "alert_category": "ataque",
    "ground_truth": "ataque"
  },
  {
    "alert_id": "ALERT-011",
    "timestamp": "2026-08-20T08:48:00Z",
    "source": "Auth_Server",
    "event_name": "NormalUserLogin",
    "severity": "low",
    "message": "Inicio de sesión correctamente autenticado de un usuario administrativo desde el puesto de trabajo interno de la clínica autorizada durante su horario habitual.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.58",
    "destination_ip": None,
    "user": "admin11",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  },
  {
    "alert_id": "ALERT-012",
    "timestamp": "2026-08-20T08:55:00Z",
    "source": "Network_Monitor",
    "event_name": "AbnormalHCEAccess",
    "severity": "critical",
    "message": "Se detecta un número anormalmente elevado de solicitudes de acceso a registros de la Historia Clínica Electrónica desde un puesto de trabajo interno de la clínica.",
    "sistema_afectado": "sistema_clinico",
    "source_ip": "192.0.2.41",
    "destination_ip": "192.0.2.100",
    "user": "admin22",
    "mitre_technique": "T1213",
    "alert_category": "ataque",
    "ground_truth": "ataque"
  },
  {
    "alert_id": "ALERT-013",
    "timestamp": "2026-08-20T09:05:00Z",
    "source": "DNS_Server",
    "event_name": "NormalDNSQuery",
    "severity": "low",
    "message": "Consulta DNS legítima realizada por un equipo administrativo para acceder a un servicio utilizado habitualmente por la clínica.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.36",
    "destination_ip": None,
    "user": "admin13",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  },
  {
    "alert_id": "ALERT-014",
    "timestamp": "2026-08-20T09:12:00Z",
    "source": "Endpoint",
    "event_name": "RoutineSoftwareUpdate",
    "severity": "low",
    "message": "Actualización rutinaria de software ejecutada correctamente en el puesto de trabajo interno del área administrativa autorizada.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.49",
    "destination_ip": None,
    "user": "admin14",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  },
  {
    "alert_id": "ALERT-015",
    "timestamp": "2026-08-20T09:18:00Z",
    "source": "File_Server",
    "event_name": "RoutineFileAccess",
    "severity": "low",
    "message": "Acceso autorizado de un usuario administrativo a un documento compartido en el servidor de archivos.",
    "sistema_afectado": "red_administrativa",
    "source_ip": "192.0.2.51",
    "destination_ip": None,
    "user": "admin15",
    "mitre_technique": None,
    "alert_category": "ruido",
    "ground_truth": "normal"
  }
]


    guardar_alertas(alertas)