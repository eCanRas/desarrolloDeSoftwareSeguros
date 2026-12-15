"""Punto de entrada: python main.py --demo"""
import sys
from pathlib import Path

# Permite ejecutarlo sin instalar el paquete, igual que tests/auth/run_tests.py.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from auth.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
