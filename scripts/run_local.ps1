python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python scripts\download_public_inputs.py --source invictus --limit 25
uvicorn backend.main:app --reload
