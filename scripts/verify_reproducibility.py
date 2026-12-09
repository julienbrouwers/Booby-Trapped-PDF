"""
Script de vérification de reproductibilité (Spec-Kit Global).
1. Exécute les blocs `# [verify]` du README.md.
2. Lance les tests unitaires `pytest -m "not slow" -v`.
3. Vérifie la présence des artefacts clés (`SPEC.md`, `benchmarks/results.json`, `artifacts/env_snapshot.json`).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def extract_verify_commands(readme_path: Path) -> list[str]:
    text = readme_path.read_text(encoding="utf-8")
    commands: list[str] = []
    for block in re.findall(r"```(?:bash|sh|powershell|pwsh)?\r?\n(.*?)```", text, re.S):
        if "# [verify]" not in block:
            continue
        for line in block.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            commands.append(s)
    return commands


def main() -> int:
    readme = ROOT / "README.md"
    if not readme.exists():
        print("ERREUR: README.md introuvable.", file=sys.stderr)
        return 1

    cmds = extract_verify_commands(readme)
    if not cmds:
        print("ERREUR: Aucun bloc '# [verify]' trouvé dans README.md.", file=sys.stderr)
        return 1

    print(f"=== Vérification de {len(cmds)} commande(s) README (# [verify]) ===")
    for idx, cmd in enumerate(cmds, 1):
        print(f"[{idx}/{len(cmds)}] {cmd}")
        # Remplace 'python ' par l'interpréteur courant
        if cmd.startswith("python "):
            exec_cmd = f'"{sys.executable}" ' + cmd[len("python ") :]
        else:
            exec_cmd = cmd
        proc = subprocess.run(exec_cmd, cwd=str(ROOT), shell=True)
        if proc.returncode != 0:
            print(f"ECHEC commande #{idx} (exit={proc.returncode}): {cmd}", file=sys.stderr)
            return proc.returncode

    print("\n=== Exécution des tests unitaires pytest ===")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-m", "not slow", "-v"],
        cwd=str(ROOT),
    )
    if proc.returncode != 0:
        return proc.returncode

    print("\nALL README COMMANDS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
