#!/usr/bin/env python3
# Brief: Uma pasta por rodada do experimento EDoS.
#
# Cada execução do edos.py grava tudo o que produz (capturas, final_report.csv,
# edos_cost.csv, qos_l*.csv, pyDash, manifesto, métricas, gráfico e logs) em
# RESULTS_DIR/<nome>_<AAAAMMDD_HHMMSS>/. Antes, tudo ia para flows/ e só era
# sobrescrito quando o nome batia: uma rodada com menos clientes herdava os
# qos_l*.csv de rodadas anteriores e o edos_metrics contava todos.
#
# Este módulo concentra as regras de nome e de busca das rodadas, usadas pelo
# edos.py, pela GUI, pelo edos_metrics.py e pelo plot_edos.py.

import re
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_RESULTS_DIR = 'rodadas'
# <nome>_AAAAMMDD_HHMMSS, com sufixo _N opcional se duas rodadas caírem no mesmo segundo
_STAMP = re.compile(r'^(?P<name>.+)_(?P<stamp>\d{8}_\d{6})(?:_\d+)?$')


def results_root(results_dir=None) -> Path:
    """Pasta-mãe das rodadas, relativa a lst2.0/demonstration se não for absoluta."""
    root = Path(results_dir or DEFAULT_RESULTS_DIR).expanduser()
    if not root.is_absolute():
        root = BASE_DIR / root
    return root


def slug(text) -> str:
    """Nome seguro para pasta: minúsculas, letras/números/-/_ apenas."""
    text = str(text or '').strip().lower()
    text = re.sub(r'[^a-z0-9_-]+', '-', text)
    return re.sub(r'-{2,}', '-', text).strip('-_')[:60]


def default_name(values: dict) -> str:
    """Nome automático quando EXPERIMENT_NAME está vazio, ex.: yoyo-slowpost-2atk-seed1337."""
    seed = values.get('SEED', 0)
    attackers = int(values.get('NUM_ATTACKERS', 0) or 0)
    if attackers <= 0:
        return f"benigno-seed{seed}"
    return (f"{values.get('ATTACK_MODE', 'ataque')}-{values.get('SLOW_TEST', '')}"
            f"-{attackers}atk-seed{seed}")


def run_name(values: dict) -> str:
    return slug(values.get('EXPERIMENT_NAME')) or slug(default_name(values)) or 'rodada'


def new_run_dir(values: dict, when=None) -> Path:
    """Cria e devolve RESULTS_DIR/<nome>_<AAAAMMDD_HHMMSS>/ (nunca reaproveita uma pasta)."""
    root = results_root(values.get('RESULTS_DIR'))
    stamp = time.strftime('%Y%m%d_%H%M%S', time.localtime(when))
    base = f"{run_name(values)}_{stamp}"
    path, n = root / base, 2
    while path.exists():
        path, n = root / f"{base}_{n}", n + 1
    path.mkdir(parents=True)
    return path


def parse_run_dir(path) -> dict:
    """Nome e data/hora de uma pasta de rodada (data vazia se o nome fugir do padrão)."""
    name = Path(path).name
    m = _STAMP.match(name)
    if not m:
        return {'name': name, 'stamp': '', 'label': name}
    try:
        dt = time.strptime(m.group('stamp'), '%Y%m%d_%H%M%S')
        label = time.strftime('%d/%m/%Y %H:%M:%S', dt)
    except ValueError:
        label = m.group('stamp')
    return {'name': m.group('name'), 'stamp': m.group('stamp'), 'label': label}


def list_runs(results_dir=None) -> list:
    """Pastas de rodada, da mais recente para a mais antiga."""
    root = results_root(results_dir)
    if not root.is_dir():
        return []
    runs = [p for p in root.iterdir() if p.is_dir()]
    # Pela data/hora do nome; pastas fora do padrão vão pelo mtime.
    runs.sort(key=lambda p: (parse_run_dir(p)['stamp'] or
                             time.strftime('%Y%m%d_%H%M%S',
                                           time.localtime(p.stat().st_mtime)),
                             p.name),
              reverse=True)
    return runs


def latest_run_dir(results_dir=None, require='edos_cost.csv'):
    """Rodada mais recente que já tenha `require` (None se não houver)."""
    for run in list_runs(results_dir):
        if not require or (run / require).exists():
            return run
    return None
