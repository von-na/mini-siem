# Mini-SIEM Security Analytics
 
Big Data Analytics course project, scenario 12: Rogue IoT Camera in a Dorm Network.
It analyzes firewall and DNS logs using EDA, clustering (K-Means, HDBSCAN) and a Streamlit dashboard.
 
## Run
 
Requires [uv](https://docs.astral.sh/uv/). Put `firewall.csv` and `dns.csv` in `data/`.
Run these commands from the project root.
 
1. Install dependencies:
```bash
uv sync
```
2. Open Jupyter:
```bash
uv run jupyter lab
```
   In `notebooks/`, use **Restart Kernel and Run All Cells** on each, in order:
   `01_eda.ipynb`, `02_features.ipynb`, `03_clustering.ipynb`.
3. Start the dashboard (in a new terminal, or after stopping Jupyter):
```bash
uv run streamlit run dashboard/app.py
```
