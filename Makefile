.PHONY: test api benchmark

test:
	cd services/api && PYTHONPATH=. pytest -q

api:
	cd services/api && uvicorn app.main:app --reload --port 8000

benchmark:
	cd services/api && PYTHONPATH=. python -c "from pathlib import Path; from app.benchmark import evaluate_seeded; import json; print(json.dumps(evaluate_seeded(Path('../../samples/seeded').resolve()), indent=2))"
