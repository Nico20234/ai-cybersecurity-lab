# AI Cybersecurity Lab 🤖🔐

Repositorio de proyectos que integran **Inteligencia Artificial y Ciberseguridad**, con ejemplos prácticos de:
- Detección de anomalías en logs de autenticación.
- Clasificación y priorización de vulnerabilidades de contenedores (Trivy).
- Identificación de patrones en escaneos de puertos.
- Dashboard interactivo con Streamlit para centralizar resultados.

## 🚀 Objetivo
Demostrar cómo la IA y el análisis de datos pueden potenciar tareas de **Blue Team, Red Team y DevSecOps**.

## 📂 Contenido
- `notebooks/log_anomaly_detection.ipynb`: Detección de accesos sospechosos en logs.
- `notebooks/vuln_classification.ipynb`: Priorización automática de vulnerabilidades.
- `notebooks/portscan_patterns.ipynb`: Clasificación de servidores según exposición.
- `dashboards/streamlit_app.py`: Dashboard integrado.
- `datasets/`: Datos de ejemplo (se pueden reemplazar por datos reales).
- `screenshots/`: Capturas de las ejecuciones.

## ▶️ Cómo correr el dashboard
```bash
pip install -r requirements.txt
streamlit run dashboards/streamlit_app.py

