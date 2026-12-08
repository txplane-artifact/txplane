"""Support module-qualified unittest discovery as well as direct script execution."""
from pathlib import Path
import sys

# Test modules also import sibling fixtures when run as standalone programs.
sys.path.insert(0, str(Path(__file__).resolve().parent))
