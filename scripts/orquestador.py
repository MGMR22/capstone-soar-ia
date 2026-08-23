import json
from pathlib import Path


# Localizamos la carpeta data del proyecto
DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Archivo que contiene las alertas generadas
INPUT_FILE = DATA_DIR / "alertas.json"


def cargar_alertas():
    """Lee las alertas desde el archivo JSON."""

    with open(INPUT_FILE, "r", encoding="utf-8") as archivo:
        alertas = json.load(archivo)

    return alertas

def triage_por_reglas(alerta):
    """Clasifica una alerta utilizando reglas estáticas."""

    if alerta["alert_category"] == "ataque":
        return "ataque"

    return "normal"

def guardar_resultados(resultados):
    """Guarda los resultados del triage por reglas."""

    output_file = DATA_DIR / "resultados_reglas.json"

    with open(output_file, "w", encoding="utf-8") as archivo:
        json.dump(resultados, archivo, indent=4, ensure_ascii=False)

    print(f"\nResultados guardados en: {output_file}")

def evaluar_resultados(resultados):
    """Compara el resultado de las reglas con el ground truth."""

    aciertos = 0
    errores = 0

    for alerta in resultados:
        if alerta["resultado_reglas"] == alerta["ground_truth"]:
            aciertos += 1
        else:
            errores += 1

    total = len(resultados)

    precision = aciertos / total if total > 0 else 0

    print("\n--- Evaluación del triage por reglas ---")
    print(f"Total de alertas: {total}")
    print(f"Aciertos: {aciertos}")
    print(f"Errores: {errores}")
    print(f"Precisión: {precision:.2%}")

if __name__ == "__main__":

    alertas = cargar_alertas()

    print(f"Se han cargado {len(alertas)} alertas desde alertas.json.")

    print("\nResultado del triage por reglas:")

    for alerta in alertas:
        resultado = triage_por_reglas(alerta)
        alerta["resultado_reglas"] = resultado

        print(
            f"{alerta['alert_id']} -> "
            f"{resultado}"
        )

    guardar_resultados(alertas)

    evaluar_resultados(alertas)