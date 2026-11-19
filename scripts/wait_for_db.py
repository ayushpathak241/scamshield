"""Wait until the database accepts connections (used by the app container before it migrates and starts)."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from db.session import engine

for attempt in range(1, 61):
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        print("database ready")
        sys.exit(0)
    except SQLAlchemyError as exc:
        print(f"waiting for the database ({attempt}/60): {type(exc).__name__}", flush=True)
        time.sleep(2)
sys.exit("database did not become ready in 2 minutes")
