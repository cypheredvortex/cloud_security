"""Run the fixed synthetic Wazuh integration check from the local console."""

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock, Thread


ROOT = Path(__file__).resolve().parents[1]


class WazuhCheck:
    def __init__(self, stack, evidence_path):
        self.stack = stack
        self.evidence_path = evidence_path
        self.lock = Lock()
        self.state = {"status": "ready" if stack else "unconfigured"}
        if stack and evidence_path.is_file():
            try:
                self.state = json.loads(evidence_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass

    def status(self):
        with self.lock:
            return self.state

    def start(self):
        with self.lock:
            if not self.stack or self.state["status"] == "running":
                return False
            self.state = {"status": "running"}
            Thread(target=self.run, daemon=True).start()
            return True

    def run(self):
        try:
            # The path is supplied at process startup and the browser never provides shell arguments.
            result = subprocess.run([sys.executable, str(ROOT / "tests/check_local_stack.py"), str(self.stack), "--json"],
                                    cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=330, check=True)
            state = {"status": "passed", "checked_at": datetime.now(timezone.utc).isoformat(),
                     "evidence": json.loads(result.stdout)}
            pending = self.evidence_path.with_suffix(".tmp")
            pending.write_text(json.dumps(state), encoding="utf-8")
            pending.replace(self.evidence_path)
        except (OSError, ValueError, subprocess.SubprocessError):
            state = {"status": "error", "message": "Le contrôle n’a pas abouti. Vérifiez que Docker et la pile pfa-local sont démarrés."}
        with self.lock:
            self.state = state
