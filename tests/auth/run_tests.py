import sys
import unittest
from pathlib import Path


if __name__ == "__main__":
    directorio = Path(__file__).resolve().parent
    src_dir = directorio.parents[1] / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))

    loader = unittest.TestLoader()
    suite = loader.discover(
        start_dir=str(directorio),
        pattern="test_*.py",
    )

    runner = unittest.TextTestRunner(verbosity=2)
    resultado = runner.run(suite)

    raise SystemExit(0 if resultado.wasSuccessful() else 1)
