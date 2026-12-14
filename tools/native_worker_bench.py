"""Сравнить C++23 replay с независимым Python-эталоном, не запуская исследуемые DLL."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bench.native_cpp import main

if __name__ == "__main__":
    sys.exit(main())
