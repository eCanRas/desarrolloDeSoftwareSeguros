import unittest
from pathlib import Path


if __name__ == "__main__":

    directorio = Path(__file__).resolve().parent

    loader = unittest.TestLoader()

    suite = loader.discover(
        start_dir=str(directorio),
        pattern="test_*.py"
    )

    runner = unittest.TextTestRunner(verbosity=2)

    resultado = runner.run(suite)

    raise SystemExit(0 if resultado.wasSuccessful() else 1)