# Smoke test S1: rodada BENIGNA curta (par da S2, mesma seed, frota e duração).
# Aplicada com `edos.py --gui-overrides` (o rodar_smoke.sh copia este arquivo
# para ../.edos_overrides.py e apaga depois). Só muda o que está aqui; o resto
# vem do edos_config.py, inclusive a semântica AWS do autoscaler.
EXPERIMENT_NAME = 'smoke-s1-benigna'
SEED = 1337
NUM_ATTACKERS = 0
FLEET = [
    {'profile': 'mixed',    'count': 2},
    {'profile': 'browsing', 'count': 1},
    {'profile': 'mailing',  'count': 1},
    {'profile': 'pydash',   'count': 1},
]
PYDASH_ENABLED = True
CLIENT_BW_MBIT = 120
# 15 min: a S2 precisa de ~12 min de pulso para ver o 2º scale-out, e o custo
# pareado (NCO/EAF) exige a mesma janela nas duas rodadas.
EXPERIMENT_DURATION = 900
