# Smoke test S2: yo-yo CURTO, mesma seed/frota/duração da S1.
# Tempos do pulso são os mesmos da campanha (AWS): 720 s ON. Em 900 s a rodada
# cobre o pulso inteiro (scale-out 1->2->3) e 180 s de OFF; o scale-in (15
# datapoints de 60 s + dreno) NÃO cabe aqui e fica para a 1ª rodada grande.
EXPERIMENT_NAME = 'smoke-s2-yoyo'
SEED = 1337
NUM_ATTACKERS = 2
ATTACK_MODE = 'yoyo'
SLOW_TEST = 'slowloris'
PULSE_ON = 720
PULSE_OFF = 1620
FLEET = [
    {'profile': 'mixed',    'count': 2},
    {'profile': 'browsing', 'count': 1},
    {'profile': 'mailing',  'count': 1},
    {'profile': 'pydash',   'count': 1},
]
PYDASH_ENABLED = True
CLIENT_BW_MBIT = 120
EXPERIMENT_DURATION = 900
