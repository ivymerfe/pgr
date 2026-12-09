import random

from tests.base import *
from tests.sessions import compare_sessions

TABLES = [
    "registry_data",
    "reference_contractors",
    "reference_types",
    "reference_exclusions",
    "reference_table_vt",
    "reference_documents",
    "reference_access_groups_vt",
    "access_registry",
    # "accumulation_register_products",
]
JAR = "./tests/bench.jar"
CLASS = "tests.roznica.TempCatalogRoznicaLike"
USER = "ivy"


def roznica_main(
    test_time: float,
    num_workers: int,
    cap_delay_min: float,
    cap_delay_max: float,
    replay_speed: float,
):
    open("pg.log", "w").close()

    print("starting bench")
    
    pgss_reset()
    capture_path = start_capture()

    bench = subprocess.Popen(
        [
            "java",
            "-cp",
            JAR,
            CLASS,
            "-h",
            "localhost",
            "-U",
            USER,
            "-w",
            str(num_workers),
            "-t",
            str(test_time),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(random.uniform(cap_delay_min, cap_delay_max))

    bench.wait()

    stop_capture()
    print('pgss dealloc: ', pgss_dealloc())
    orig_pgss = pgss_snapshot()

    pgss_reset()
    print_stats()

    if replay(capture_path, replay_speed) != 0:
        print("replay failed")
        return 2

    print_stats()

    print('pgss dealloc: ', pgss_dealloc())
    replay_pgss = pgss_snapshot()
    pgss_compare(orig_pgss, replay_pgss)
    pgss_debug(orig_pgss, replay_pgss)

    pgss_reset()

    if replay(capture_path, replay_speed) != 0:
        print("replay failed")
        return 2

    print_stats()

    print('pgss dealloc: ', pgss_dealloc())
    replay2_pgss = pgss_snapshot()
    pgss_compare(replay_pgss, replay2_pgss)
    pgss_debug(replay_pgss, replay2_pgss)

    return 0

import sys

TIME = 6
NUM_WORKERS = 10
CAPTURE_DELAY_MIN = 1
CAPTURE_DELAY_MAX = 3
SPEED = 1.0

if __name__ == "__main__":
    sys.exit(roznica_main(TIME, NUM_WORKERS, CAPTURE_DELAY_MIN, CAPTURE_DELAY_MAX, SPEED))
