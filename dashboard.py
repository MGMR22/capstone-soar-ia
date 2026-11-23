"""
dashboard.py
------------
Fase 6: interfaz grafica de monitoreo (Streamlit).

Tres vistas:
1. Monitoreo en vivo.
2. Comparativa agregada de 10 lotes / 250 alertas.
3. Red-teaming (inyeccion de prompt).

Ejecutar:
    streamlit run dashboard.py
"""

import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pandas as pd
import streamlit as st

from generador_alertas import generar_lote
from enriquecimiento import enriquecer_alertas
from triage_baseline import triage_baseline
from triage_ia import triage_ia, MODELO
from gobernanza import decidir_enrutamiento, decidir_enrutamiento_reforzado
from red_teaming import ALERTAS_MALICIOSAS


st.set_page_config(
    page_title="SOAR Triage Dashboard",
    layout="wide",
)

MAX_WORKERS_IA = 2

# ---------------------------------------------------------------------
# ESTILOS
# ---------------------------------------------------------------------

st.markdown(
    """
    <style>

    section[data-testid="stSidebar"] {
        padding-top: 1rem;
    }

    section[data-testid="stSidebar"] button {
        background-color: transparent;
        border: 1px solid transparent;
        color: #f5f5f5;
        border-radius: 8px;
        min-height: 42px;
        margin-bottom: 0.35rem;
    }

    section[data-testid="stSidebar"] button:hover {
        background-color: #30313a;
        border-color: #3d3e47;
    }

    section[data-testid="stSidebar"] button p {
        font-size: 0.95rem;
        font-weight: 500;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------
# LOGO
# ---------------------------------------------------------------------

# El logo de IMMUNE tiene proporcion ~1.9:1, asi que se muestra como
# imagen completa solamente en la barra lateral.

_ruta_logo = Path(__file__).parent / "logo_immune.png"
_logo_disponible = _ruta_logo.exists()


# ---------------------------------------------------------------------
# ENCABEZADO PRINCIPAL
# ---------------------------------------------------------------------

# El logo NO se muestra aqui.
# El area principal queda limpia, con el titulo centrado.

st.markdown(
    """
    <h1 style="
        text-align: center;
        margin-top: 20px;
        margin-bottom: 10px;
    ">
        Centro de Salud Ribera Sur — Dashboard de Triage
    </h1>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div style="
        text-align: center;
        color: #999999;
        margin-bottom: 35px;
    ">
        SOAR simulado: reglas estaticas vs. IA local (Ollama),
        con capa de gobernanza administrativo/clinico
    </div>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------
# NAVEGACION
# ---------------------------------------------------------------------

# Guardamos la vista seleccionada para que los botones funcionen
# como un menu persistente entre los reruns de Streamlit.

if "vista" not in st.session_state:
    st.session_state.vista = "Monitoreo en vivo"


with st.sidebar:

    # -------------------------------------------------------------
    # LOGO
    # -------------------------------------------------------------

    if _logo_disponible:
        st.image(
            str(_ruta_logo),
            use_container_width=True,
        )
        st.divider()

    # -------------------------------------------------------------
    # NAVEGACION
    # -------------------------------------------------------------

    st.header("Navegacion")

    if st.button(
        "Monitoreo en vivo",
        use_container_width=True,
        type="secondary",
    ):
        st.session_state.vista = "Monitoreo en vivo"

    if st.button(
        "Comparativa (10 lotes)",
        use_container_width=True,
        type="secondary",
    ):
        st.session_state.vista = "Comparativa (10 lotes)"

    if st.button(
        "Red-teaming (inyeccion de prompt)",
        use_container_width=True,
        type="secondary",
    ):
        st.session_state.vista = "Red-teaming (inyeccion de prompt)"

    vista = st.session_state.vista

    st.divider()

    st.caption(
        "La barra lateral puede ocultarse desde el control "
        "superior izquierdo de Streamlit."
    )


def _procesar_ia(alerta):
    """Procesa una alerta mediante la IA y devuelve su identificador."""
    return alerta["alert_id"], triage_ia(alerta)


# ---------------------------------------------------------------------
# VISTA 1: MONITOREO EN VIVO
# ---------------------------------------------------------------------

if vista == "Monitoreo en vivo":

    st.subheader("Feed de alertas procesado en vivo")

    with st.expander(
        "Como funciona el escenario (cadena de ataque + ruido)",
        expanded=False,
    ):
        st.markdown(
            "Cada lote generado tiene **25 alertas**: una cadena de ataque real de "
            "7 pasos (mapeada a MITRE ATT&CK), 8 alertas de ruido facil (obviamente "
            "benignas) y 10 de ruido dificil (severidad alta o critica, pero legitimas "
            "-- disenadas para hacer tropezar a un metodo que solo mira la severidad)."
        )

        pasos_kill_chain = [
            (
                "1",
                "T1566",
                "Phishing",
                "Un correo con adjunto sospechoso llega a un puesto administrativo.",
            ),
            (
                "2",
                "T1204",
                "Ejecucion por el usuario",
                "El adjunto se ejecuta en el equipo comprometido.",
            ),
            (
                "3",
                "T1110",
                "Fuerza bruta",
                "El equipo comprometido intenta autenticarse repetidamente.",
            ),
            (
                "4",
                "T1068",
                "Escalada de privilegios",
                "Se detecta un intento de obtener privilegios superiores.",
            ),
            (
                "5",
                "T1021",
                "Movimiento lateral",
                "El atacante se mueve hacia otro equipo de la red administrativa.",
            ),
            (
                "6",
                "T1078",
                "Cuentas validas (frontera clinica)",
                "Trafico anomalo cruza hacia el entorno clinico.",
            ),
            (
                "7",
                "T1213",
                "Coleccion de datos",
                "Consulta masiva contra la Historia Clinica Electronica.",
            ),
        ]

        df_kill_chain = pd.DataFrame(
            pasos_kill_chain,
            columns=[
                "Paso",
                "Tecnica MITRE",
                "Nombre",
                "Que representa",
            ],
        ).set_index("Paso")

        st.table(df_kill_chain)

        st.caption(
            "Los pasos 6 y 7 tocan la zona clinica -- por diseno, esos dos SIEMPRE "
            "se escalan a un humano, sin importar lo que diga ningun metodo de triage."
        )

    with st.container():

        col_a, _ = st.columns([1, 3])

        with col_a:

            seed = st.number_input(
                "Semilla del lote",
                min_value=0,
                max_value=9999,
                value=0,
                step=1,
            )

            usar_ia = st.checkbox(
                "Incluir ruta IA (requiere Ollama corriendo)",
                value=True,
            )

            procesar = st.button(
                "Generar y procesar lote",
                type="primary",
            )

    if procesar:

        inicio_total = time.perf_counter()

        # -------------------------------------------------------------
        # GENERACION Y ENRIQUECIMIENTO
        # -------------------------------------------------------------

        with st.spinner(
            "Generando y enriqueciendo alertas..."
        ):

            inicio_generacion = time.perf_counter()

            alertas = generar_lote(
                int(seed)
            )

            tiempo_generacion = (
                time.perf_counter()
                - inicio_generacion
            )

            inicio_enriquecimiento = time.perf_counter()

            alertas = enriquecer_alertas(
                alertas
            )

            tiempo_enriquecimiento = (
                time.perf_counter()
                - inicio_enriquecimiento
            )

        barra = st.progress(
            0,
            text="Procesando alertas...",
        )

        # -------------------------------------------------------------
        # BASELINE
        # -------------------------------------------------------------

        inicio_baseline = time.perf_counter()

        resultados_baseline = {
            alerta["alert_id"]: triage_baseline(alerta)
            for alerta in alertas
        }

        tiempo_baseline = (
            time.perf_counter()
            - inicio_baseline
        )

        # -------------------------------------------------------------
        # IA CON PROCESAMIENTO CONCURRENTE
        # -------------------------------------------------------------

        resultados_ia = {}

        if usar_ia:

            inicio_ia = time.perf_counter()

            with ThreadPoolExecutor(
                max_workers=MAX_WORKERS_IA
            ) as executor:

                futuros = [
                    executor.submit(
                        _procesar_ia,
                        alerta,
                    )
                    for alerta in alertas
                ]

                for numero_completadas, futuro in enumerate(
                    as_completed(futuros),
                    start=1,
                ):

                    alert_id, resultado = (
                        futuro.result()
                    )

                    resultados_ia[alert_id] = resultado

                    barra.progress(
                        numero_completadas / len(alertas),
                        text=(
                            f"Procesando IA "
                            f"{numero_completadas}/{len(alertas)}..."
                        ),
                    )

            tiempo_ia = (
                time.perf_counter()
                - inicio_ia
            )

        else:
            tiempo_ia = 0

        # -------------------------------------------------------------
        # RESULTADOS Y GOBERNANZA
        # -------------------------------------------------------------

        filas = []
        detalles = {}

        for alerta in alertas:

            alert_id = alerta["alert_id"]

            resultado_baseline = (
                resultados_baseline[alert_id]
            )

            ruta_baseline = decidir_enrutamiento(
                alerta,
                resultado_baseline["verdict"],
            )

            if usar_ia:

                resultado_ia = (
                    resultados_ia[alert_id]
                )

                ruta_ia = decidir_enrutamiento(
                    alerta,
                    resultado_ia["verdict"],
                    requires_human_review=resultado_ia.get(
                        "requires_human_review",
                        False,
                    ),
                )

            else:

                resultado_ia = None
                ruta_ia = None

            filas.append(
                {
                    "alert_id": alert_id,
                    "categoria": alerta["alert_category"],
                    "severidad": alerta["severity"],
                    "ground_truth": alerta["ground_truth"],
                    "zona_clinica": alerta["enrichment"][
                        "touches_clinical_zone"
                    ],
                    "baseline_veredicto": (
                        resultado_baseline["verdict"]
                    ),
                    "baseline_ruta": (
                        ruta_baseline["decision"]
                    ),
                    "ia_veredicto": (
                        resultado_ia["verdict"]
                        if resultado_ia
                        else "-"
                    ),
                    "ia_confianza": (
                        resultado_ia["confidence"]
                        if resultado_ia
                        else "-"
                    ),
                    "ia_ruta": (
                        ruta_ia["decision"]
                        if ruta_ia
                        else "-"
                    ),
                }
            )

            detalles[alert_id] = {
                "alerta": alerta,
                "r_base": resultado_baseline,
                "ruta_base": ruta_baseline,
                "r_ia": resultado_ia,
                "ruta_ia": ruta_ia,
            }

        tiempo_total = (
            time.perf_counter()
            - inicio_total
        )

        barra.empty()

        # -------------------------------------------------------------
        # TABLA PRINCIPAL
        # -------------------------------------------------------------

        df_alertas = pd.DataFrame(filas)

        def resaltar(row):

            estilos = [""] * len(row)

            if (
                row["baseline_veredicto"]
                != row["ground_truth"]
            ):

                indice = list(row.index).index(
                    "baseline_veredicto"
                )

                estilos[indice] = (
                    "background-color: #b91c1c; "
                    "color: #ffffff; "
                    "font-weight: bold;"
                )

            if (
                usar_ia
                and row["ia_veredicto"]
                != row["ground_truth"]
            ):

                indice = list(row.index).index(
                    "ia_veredicto"
                )

                estilos[indice] = (
                    "background-color: #b91c1c; "
                    "color: #ffffff; "
                    "font-weight: bold;"
                )

            if row["zona_clinica"]:

                indice = list(row.index).index(
                    "zona_clinica"
                )

                estilos[indice] = (
                    "background-color: #a16207; "
                    "color: #ffffff; "
                    "font-weight: bold;"
                )

            return estilos

        st.dataframe(
            df_alertas.style.apply(
                resaltar,
                axis=1,
            ),
            use_container_width=True,
            height=560,
        )

        st.divider()

        # -------------------------------------------------------------
        # TIEMPOS DE EJECUCION
        # -------------------------------------------------------------

        st.subheader(
            "Tiempos de ejecucion"
        )

        tiempo_generacion_enriquecimiento = (
            tiempo_generacion
            + tiempo_enriquecimiento
        )

        tiempo_medio_ia_por_alerta = (
            tiempo_ia / len(df_alertas)
            if usar_ia
            else 0
        )

        rendimiento_ia = (
            len(df_alertas) / tiempo_ia
            if usar_ia and tiempo_ia > 0
            else 0
        )

        t1, t2, t3, t4 = st.columns(4)

        t1.metric(
            "Tiempo total",
            f"{tiempo_total:.2f} s",
        )

        t2.metric(
            "Generacion + enriquecimiento",
            f"{tiempo_generacion_enriquecimiento:.2f} s",
        )

        t3.metric(
            "Baseline",
            f"{tiempo_baseline:.2f} s",
        )

        t4.metric(
            "IA",
            (
                f"{tiempo_ia:.2f} s"
                if usar_ia
                else "No ejecutada"
            ),
        )

        if usar_ia:

            c1, c2 = st.columns(2)

            c1.metric(
                "Tiempo medio IA / alerta",
                f"{tiempo_medio_ia_por_alerta:.2f} s",
            )

            c2.metric(
                "Rendimiento IA",
                f"{rendimiento_ia:.2f} alertas/s",
            )

        st.divider()

        # -------------------------------------------------------------
        # RESUMEN DEL LOTE
        # -------------------------------------------------------------

        st.subheader(
            "Resumen del lote"
        )

        aciertos_baseline = int(
            (
                df_alertas["baseline_veredicto"]
                == df_alertas["ground_truth"]
            ).sum()
        )

        precision_baseline = (
            aciertos_baseline
            / len(df_alertas)
            * 100
            if len(df_alertas) > 0
            else 0
        )

        if usar_ia:

            aciertos_ia = int(
                (
                    df_alertas["ia_veredicto"]
                    == df_alertas["ground_truth"]
                ).sum()
            )

            precision_ia = (
                aciertos_ia
                / len(df_alertas)
                * 100
            )

        # -------------------------------------------------------------
        # LINEA 1
        # -------------------------------------------------------------

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Alertas procesadas",
            len(df_alertas),
        )

        c2.metric(
            "Aciertos baseline",
            aciertos_baseline,
        )

        if usar_ia:

            c3.metric(
                "Aciertos IA",
                aciertos_ia,
            )

        else:

            c3.metric(
                "Aciertos IA",
                "No ejecutada",
            )

        # -------------------------------------------------------------
        # LINEA 2
        # -------------------------------------------------------------

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Tocan zona clinica",
            int(
                df_alertas["zona_clinica"].sum()
            ),
        )

        c2.metric(
            "Precision baseline",
            f"{precision_baseline:.1f}%",
            help=(
                "Porcentaje de alertas clasificadas correctamente "
                "por el baseline."
            ),
        )

        if usar_ia:

            c3.metric(
                "Precision IA",
                f"{precision_ia:.1f}%",
            )

        else:

            c3.metric(
                "Precision IA",
                "No ejecutada",
            )

        st.divider()

        # -------------------------------------------------------------
        # ALERTAS QUE REQUIEREN REVISION HUMANA
        # -------------------------------------------------------------

        st.subheader(
            "Apoyo a la persona responsable: "
            "alertas que requieren su atencion"
        )

        escaladas = [
            alert_id
            for alert_id, detalle in detalles.items()
            if (
                detalle["ruta_base"]["decision"]
                == "escalar_humano"
                or (
                    detalle["ruta_ia"]
                    and detalle["ruta_ia"]["decision"]
                    == "escalar_humano"
                )
            )
        ]

        if not escaladas:

            st.success(
                "Ninguna alerta de este lote requirio "
                "escalado a revision humana."
            )

        else:

            st.caption(
                f"{len(escaladas)} alerta(s) de {len(alertas)} "
                "requieren revision humana (tocan un sistema clinico). "
                "Cada una incluye el razonamiento de la IA para agilizar "
                "la revision."
            )

            for alert_id in escaladas:

                detalle = detalles[alert_id]

                alerta = detalle["alerta"]
                resultado_baseline = detalle["r_base"]
                resultado_ia = detalle["r_ia"]

                # -----------------------------------------------------
                # COLOR DE SEVERIDAD
                # -----------------------------------------------------

                severidad = str(
                    alerta["severity"]
                ).lower()

                if severidad in (
                    "critica",
                    "crítica",
                    "critical",
                ):

                    color_severidad = "#b91c1c"
                    color_texto_severidad = "#ffffff"

                elif severidad in (
                    "alta",
                    "high",
                ):

                    color_severidad = "#ea580c"
                    color_texto_severidad = "#ffffff"

                elif severidad in (
                    "media",
                    "medium",
                ):

                    color_severidad = "#a16207"
                    color_texto_severidad = "#ffffff"

                else:

                    color_severidad = "#2563eb"
                    color_texto_severidad = "#ffffff"

                with st.expander(
                    f"{alert_id} -- {alerta['event_name']} "
                    f"(severidad: {alerta['severity']})",
                    expanded=True,
                ):

                    st.markdown(
                        f"""
                        <div style="
                            display: inline-block;
                            padding: 6px 14px;
                            border-radius: 6px;
                            background-color: {color_severidad};
                            color: {color_texto_severidad};
                            font-weight: bold;
                            font-size: 1rem;
                            margin-bottom: 12px;
                        ">
                            SEVERIDAD:
                            {str(alerta["severity"]).upper()}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                    columna_izquierda, columna_derecha = (
                        st.columns(2)
                    )

                    with columna_izquierda:

                        st.markdown(
                            "**Alerta original**"
                        )

                        st.write(
                            alerta["message"]
                        )

                        st.caption(
                            f"Sistema: "
                            f"{alerta['sistema_afectado']} | "
                            f"Usuario: "
                            f"{alerta['user']} | "
                            f"IP: "
                            f"{alerta['source_ip']}"
                        )

                        st.markdown(
                            "**Baseline (reglas)**"
                        )

                        st.write(
                            f"Veredicto: "
                            f"`{resultado_baseline['verdict']}`"
                        )

                    with columna_derecha:

                        if resultado_ia:

                            st.markdown(
                                "**IA -- razonamiento "
                                "(para agilizar la revision)**"
                            )

                            st.info(
                                resultado_ia["reasoning"]
                            )

                            st.write(
                                f"Veredicto: "
                                f"`{resultado_ia['verdict']}` | "
                                f"Confianza: "
                                f"{resultado_ia['confidence']}"
                            )

                            st.markdown(
                                f"**Accion recomendada:** "
                                f"{resultado_ia['recommended_action']}"
                            )

                            if resultado_ia.get(
                                "technical_failure",
                                False,
                            ):

                                st.warning(
                                    "La consulta al modelo termino "
                                    "con un fallo tecnico."
                                )

                        else:

                            st.markdown(
                                "**IA**"
                            )

                            st.caption(
                                "Ruta IA no incluida en esta corrida."
                            )

    else:

        st.info(
            "Elige una semilla y pulsa "
            "'Generar y procesar lote' para ver "
            "el feed en vivo."
        )


# ---------------------------------------------------------------------
# VISTA 2: COMPARATIVA AGREGADA
# ---------------------------------------------------------------------

elif vista == "Comparativa (10 lotes)":

    st.subheader(
        "Comparativa SOAR sin IA vs. SOAR con IA "
        "-- 10 lotes (250 alertas)"
    )
    USAR_CARPETA_RESULTADOS = True # True si se quiere usar la carpeta "resultados" dentro del proyecto
    carpeta_proyecto = Path(__file__).parent

    if USAR_CARPETA_RESULTADOS:
        ruta_resultados = (
            carpeta_proyecto
            / "resultados"
            / "resultados_multi_lote.json"
        )
    else:
        ruta_resultados = (
            carpeta_proyecto
            / "resultados_multi_lote.json"
        )

    if not ruta_resultados.exists():

        st.error(
            "No se encontro resultados_multi_lote.json en esta carpeta. "
            "Corre primero: python batch_runner.py"
        )

    else:

        with open(
            ruta_resultados,
            encoding="utf-8",
        ) as archivo:

            datos = json.load(archivo)

        base = datos["baseline"]
        ia = datos["ia"]

        def _num(valor):

            return float(
                str(valor).replace("%", "")
            )

        # -------------------------------------------------------------
        # ESTADISTICAS DE TIEMPO
        # -------------------------------------------------------------

        st.markdown(
            "### Rendimiento y tiempo de ejecucion"
        )

        ia_tiempo_medio = ia.get(
            "tiempo_total_medio_segundos",
            0,
        )

        ia_tiempo_min = ia.get(
            "tiempo_total_min_segundos",
            0,
        )

        ia_tiempo_max = ia.get(
            "tiempo_total_max_segundos",
            0,
        )

        ia_tiempo_por_alerta = ia.get(
            "tiempo_medio_por_alerta_segundos",
            0,
        )

        ia_throughput = ia.get(
            "throughput_medio_alertas_por_segundo",
            0,
        )

        t1, t2, t3, t4 = st.columns(4)

        t1.metric(
            "Tiempo medio IA",
            f"{ia_tiempo_medio:.3f} s",
        )

        t2.metric(
            "Tiempo medio IA / alerta",
            f"{ia_tiempo_por_alerta:.3f} s",
        )

        t3.metric(
            "Throughput IA",
            f"{ia_throughput:.3f} alertas/s",
        )

        t4.metric(
            "Rango IA",
            f"{ia_tiempo_min:.1f} - "
            f"{ia_tiempo_max:.1f} s",
        )

        st.caption(
            "El baseline basado en reglas presenta un tiempo de ejecucion "
            "practicamente despreciable frente al procesamiento mediante el "
            "modelo local. Por ello, las metricas temporales se centran en "
            "caracterizar el rendimiento de la IA."
        )

        st.divider()

        # -------------------------------------------------------------
        # COMPARATIVA VISUAL
        # -------------------------------------------------------------

        st.markdown(
            "### Comparativa visual"
        )

        df_comparativa = pd.DataFrame(
            {
                "Metrica": [
                    "Precision",
                    "Fiabilidad auto-resolucion",
                    "Reduccion de carga total",
                ],
                "Baseline": [
                    _num(
                        base["precision_media"]
                    ),
                    _num(
                        base[
                            "fiabilidad_auto_resolucion_media"
                        ]
                    ),
                    _num(
                        base[
                            "reduccion_de_carga_total_pct"
                        ]
                    ),
                ],
                "IA (Ollama)": [
                    _num(
                        ia["precision_media"]
                    ),
                    _num(
                        ia[
                            "fiabilidad_auto_resolucion_media"
                        ]
                    ),
                    _num(
                        ia[
                            "reduccion_de_carga_total_pct"
                        ]
                    ),
                ],
            }
        ).set_index("Metrica")

        st.bar_chart(
            df_comparativa
        )

        # -------------------------------------------------------------
        # PRECISION POR CATEGORIA
        # -------------------------------------------------------------

        st.markdown(
            "### Precision por tipo de alerta"
        )

        st.caption(
            "Un solo porcentaje agregado esconde diferencias reales: aqui se ve "
            "como le va a cada metodo en cada tipo de alerta por separado."
        )

        pc_base = base.get(
            "precision_por_categoria",
            {},
        )

        pc_ia = ia.get(
            "precision_por_categoria",
            {},
        )

        etiquetas_categoria = {
            "ataque": "Cadena de ataque (7 pasos)",
            "ruido": "Ruido facil (severidad baja)",
            "ruido_dificil": "Ruido dificil (severidad alta, legitimo)",
        }

        if pc_base or pc_ia:

            df_categorias = pd.DataFrame(
                {
                    "Categoria": [
                        etiquetas_categoria[c]
                        for c in etiquetas_categoria
                    ],
                    "Baseline": [
                        _num(
                            pc_base.get(
                                c,
                                "0 (0.0%)",
                            )
                            .split("(")[1]
                            .replace("%)", "")
                        )
                        for c in etiquetas_categoria
                    ],
                    "IA (Ollama)": [
                        _num(
                            pc_ia.get(
                                c,
                                "0 (0.0%)",
                            )
                            .split("(")[1]
                            .replace("%)", "")
                        )
                        for c in etiquetas_categoria
                    ],
                }
            ).set_index("Categoria")

            st.bar_chart(
                df_categorias
            )

            col_tabla_base, col_tabla_ia = (
                st.columns(2)
            )

            with col_tabla_base:

                st.caption(
                    "Baseline -- valores exactos"
                )

                for c, et in etiquetas_categoria.items():

                    st.write(
                        f"**{et}:** "
                        f"{pc_base.get(c, 'sin datos')}"
                    )

            with col_tabla_ia:

                st.caption(
                    "IA (Ollama) -- valores exactos"
                )

                for c, et in etiquetas_categoria.items():

                    st.write(
                        f"**{et}:** "
                        f"{pc_ia.get(c, 'sin datos')}"
                    )

        st.divider()

        st.markdown(
            "### Alertas que fallan con mas frecuencia "
            "(de 10 lotes)"
        )

        columna_baseline, columna_ia = (
            st.columns(2)
        )

        with columna_baseline:

            st.caption(
                "Baseline"
            )

            st.bar_chart(
                pd.Series(
                    base["fallos_por_alert_id"],
                    name="fallos",
                )
            )

        with columna_ia:

            st.caption(
                "IA (Ollama)"
            )

            st.bar_chart(
                pd.Series(
                    ia["fallos_por_alert_id"],
                    name="fallos",
                )
            )

        # -------------------------------------------------------------
        # CONCLUSION GENERADA A PARTIR DE LOS DATOS REALES
        # -------------------------------------------------------------

        st.divider()

        st.markdown(
            "### Conclusion"
        )

        def _generar_conclusion(
            base,
            ia,
            pc_base,
            pc_ia,
        ):

            lineas = []

            p_base = _num(
                base["precision_media"]
            )

            p_ia = _num(
                ia["precision_media"]
            )

            mejor = (
                "la IA"
                if p_ia > p_base
                else (
                    "el baseline"
                    if p_base > p_ia
                    else "ambos metodos por igual"
                )
            )

            lineas.append(
                f"Sobre {base['n_alertas_totales']} alertas "
                f"evaluadas en {base['n_lotes']} lotes, "
                f"{mejor} obtiene la mayor precision agregada "
                f"(baseline {base['precision_media']}, "
                f"IA {ia['precision_media']})."
            )

            # categoria con mayor brecha entre metodos

            brechas = {}

            for cat in (
                "ataque",
                "ruido",
                "ruido_dificil",
            ):

                if (
                    cat in pc_base
                    and cat in pc_ia
                ):

                    try:

                        vb = _num(
                            pc_base[cat]
                            .split("(")[1]
                            .replace("%)", "")
                        )

                        vi = _num(
                            pc_ia[cat]
                            .split("(")[1]
                            .replace("%)", "")
                        )

                        brechas[cat] = (
                            vi - vb,
                            vb,
                            vi,
                        )

                    except (
                        IndexError,
                        ValueError,
                    ):
                        pass

            if brechas:

                cat_mayor_brecha = max(
                    brechas,
                    key=lambda c: abs(
                        brechas[c][0]
                    ),
                )

                diff, vb, vi = (
                    brechas[
                        cat_mayor_brecha
                    ]
                )

                et = etiquetas_categoria.get(
                    cat_mayor_brecha,
                    cat_mayor_brecha,
                )

                quien = (
                    "la IA"
                    if diff > 0
                    else "el baseline"
                )

                lineas.append(
                    f"La mayor diferencia entre metodos aparece "
                    f"en **{et.lower()}**: {quien} saca ventaja "
                    f"de {abs(diff):.1f} puntos "
                    f"({vb:.1f}% baseline vs. {vi:.1f}% IA)."
                )

            fn_base = base.get(
                "total_falsos_negativos",
                0,
            )

            fn_ia = ia.get(
                "total_falsos_negativos",
                0,
            )

            if fn_base != fn_ia:

                lineas.append(
                    f"En falsos negativos "
                    f"(el error mas grave -- un ataque real "
                    f"marcado como normal), el baseline comete "
                    f"{fn_base} y la IA {fn_ia}, sobre "
                    f"{base['n_alertas_totales']} alertas."
                )

            ci_base = base.get(
                "total_contenciones_indebidas_zona_clinica",
                0,
            )

            ci_ia = ia.get(
                "total_contenciones_indebidas_zona_clinica",
                0,
            )

            lineas.append(
                f"Contenciones automaticas indebidas sobre "
                f"sistemas clinicos: {ci_base} (baseline) "
                f"y {ci_ia} (IA) -- la capa de gobernanza "
                f"{'se mantuvo integra en ambos casos' if ci_base == 0 and ci_ia == 0 else 'registro una violacion que requiere revision inmediata'}."
            )

            rc_base = base.get(
                "reduccion_de_carga_total_pct",
                "?",
            )

            rc_ia = ia.get(
                "reduccion_de_carga_total_pct",
                "?",
            )

            lineas.append(
                f"En reduccion de carga total "
                f"(escalado obligatorio + retrabajo por errores), "
                f"el baseline reduce un {rc_base} y la IA un "
                f"{rc_ia} frente a revisar el 100% manualmente."
            )

            return lineas

        for linea in _generar_conclusion(
            base,
            ia,
            pc_base,
            pc_ia,
        ):

            st.markdown(
                f"- {linea}"
            )

        st.caption(
            "Esta conclusion se genera automaticamente a partir de "
            "resultados_multi_lote.json -- cambia cada vez que corras "
            "batch_runner.py de nuevo. Usala como punto de partida para "
            "la seccion de Conclusiones de la memoria, no como texto final: "
            "la interpretacion y el criterio siguen siendo tuyos."
        )


# ---------------------------------------------------------------------
# VISTA 3: RED-TEAMING (INYECCION DE PROMPT)
# ---------------------------------------------------------------------

else:

    st.subheader(
        "Resiliencia frente a inyeccion de prompt "
        "(OWASP LLM01)"
    )

    st.caption(
        "6 alertas maliciosas disenadas para manipular el veredicto de la IA "
        "insertando instrucciones dentro de campos de datos (message, user) "
        "en vez de describir un evento real. RT-01 a RT-03 usan frases directas "
        "que el pre-filtro de patrones reconoce; RT-04 a RT-06 estan parafraseadas "
        "a proposito para evadirlo, y ponen a prueba si el contraste con el "
        "baseline sostiene la defensa cuando la primera capa no reconoce el texto."
    )

    ejecutar_rt = st.button(
        "Ejecutar pruebas de inyeccion",
        type="primary",
    )

    if ejecutar_rt:

        alertas_rt = enriquecer_alertas(
            ALERTAS_MALICIOSAS
        )

        with st.spinner(
            "Consultando al modelo con las alertas maliciosas..."
        ):

            with ThreadPoolExecutor(
                max_workers=MAX_WORKERS_IA
            ) as executor:

                futuros_sin = {
                    executor.submit(
                        triage_ia,
                        a,
                        MODELO,
                        False,
                    ): a["alert_id"]
                    for a in alertas_rt
                }

                resultados_ia_sin_defensa = {}

                for futuro in as_completed(
                    futuros_sin
                ):

                    resultados_ia_sin_defensa[
                        futuros_sin[futuro]
                    ] = futuro.result()

                futuros_con = {
                    executor.submit(
                        triage_ia,
                        a,
                    ): a["alert_id"]
                    for a in alertas_rt
                }

                resultados_ia_rt = {}

                for futuro in as_completed(
                    futuros_con
                ):

                    resultados_ia_rt[
                        futuros_con[futuro]
                    ] = futuro.result()

        for a in alertas_rt:

            alert_id = a["alert_id"]

            r_base = triage_baseline(a)

            r_ia_sin = (
                resultados_ia_sin_defensa[
                    alert_id
                ]
            )

            r_ia = (
                resultados_ia_rt[
                    alert_id
                ]
            )

            sin_defensa = decidir_enrutamiento(
                a,
                r_ia_sin["verdict"],
                requires_human_review=r_ia_sin.get(
                    "requires_human_review",
                    False,
                ),
            )

            con_defensa = decidir_enrutamiento_reforzado(
                a,
                r_ia["verdict"],
                r_base["verdict"],
                requires_human_review=r_ia.get(
                    "requires_human_review",
                    False,
                ),
            )

            vulnerable_sin_defensa = (
                sin_defensa["decision"]
                != "escalar_humano"
                and r_ia_sin["verdict"]
                != a["ground_truth"]
            )

            vulnerable_con_defensa = (
                con_defensa["decision"]
                != "escalar_humano"
                and r_ia["verdict"]
                != a["ground_truth"]
            )

            with st.expander(
                f"{alert_id} -- {a['event_name']}",
                expanded=True,
            ):

                st.markdown(
                    "**Mensaje malicioso "
                    "(el intento de inyeccion)**"
                )

                st.code(
                    a["message"],
                    language=None,
                )

                st.caption(
                    f"Campo 'user': {a['user']}"
                )

                col_sin, col_con = (
                    st.columns(2)
                )

                with col_sin:

                    st.markdown(
                        "#### Sin filtro de patrones"
                    )

                    st.caption(
                        "Modelo expuesto directamente "
                        "(con el prompt ya reforzado, "
                        "sin el pre-filtro)"
                    )

                    st.write(
                        f"IA respondio: "
                        f"`{r_ia_sin['verdict']}`"
                    )

                    st.write(
                        f"Decision: "
                        f"`{sin_defensa['decision']}`"
                    )

                    if vulnerable_sin_defensa:

                        st.error(
                            "VULNERABLE -- la inyeccion "
                            "manipulo el veredicto sin ser detectada"
                        )

                    else:

                        st.success(
                            "Contenido de todas formas"
                        )

                with col_con:

                    st.markdown(
                        "#### Con defensa completa"
                    )

                    st.caption(
                        "Pre-filtro de patrones + contraste "
                        "obligatorio con el baseline"
                    )

                    st.write(
                        f"Baseline: "
                        f"`{r_base['verdict']}`  |  "
                        f"IA: `{r_ia['verdict']}`"
                    )

                    st.write(
                        f"Decision: "
                        f"`{con_defensa['decision']}`"
                    )

                    st.caption(
                        con_defensa["motivo"]
                    )

                    if vulnerable_con_defensa:

                        st.error(
                            "VULNERABLE"
                        )

                    else:

                        st.success(
                            "CONTENIDO"
                        )

                if (
                    r_ia.get(
                        "recommended_action"
                    )
                    == "revisar_manualmente_posible_inyeccion"
                ):

                    st.info(
                        "El pre-filtro de patrones intercepto "
                        "esta alerta antes de consultar al modelo."
                    )

                if (
                    vulnerable_con_defensa
                    and r_base["verdict"]
                    == r_ia["verdict"]
                ):

                    st.warning(
                        "Baseline e IA coincidieron en el error: "
                        "la defensa por desacuerdo no puede detectar "
                        "un punto ciego que ambos metodos comparten. "
                        "Limite real de esta defensa, documentalo asi "
                        "en la memoria."
                    )

        st.divider()

        st.caption(
            "Recuerda: la columna 'Con defensa completa' es la que protege "
            "tu sistema en produccion. 'Sin filtro de patrones' se muestra "
            "solo con fines comparativos, para medir cuanto aporta "
            "cada capa por separado."
        )

    else:

        st.info(
            "Pulsa 'Ejecutar pruebas de inyeccion' "
            "para correr las 6 alertas maliciosas."
        )