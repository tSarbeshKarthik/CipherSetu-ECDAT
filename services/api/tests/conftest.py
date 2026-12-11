import os
import tempfile

# Ensure the persistence layer (app/persistence.py) never writes to a real project
# directory during tests: point it at a throwaway SQLite file for the whole session,
# set BEFORE any test module imports app.persistence / app.capability (which read the
# env var at import time).
_tmp_db = os.path.join(tempfile.mkdtemp(prefix="ciphersetu_test_db_"), "test.db")
os.environ.setdefault("CIPHERSETU_DATABASE_URL", f"sqlite:///{_tmp_db}")
