from tests.base import *
from tests import pgbench as pb
from collections import Counter
import random
import sys

COLUMNS = dict(pb.COLUMNS)
COLUMNS["pgbench_history"] = "tid, bid, aid, delta, mtime"


def snapshot():
    print("snapshot")
    return {
        t: Counter(psql(f"select {COLUMNS[t]} from {t}").splitlines())
        for t in pb.TABLES
    }


def main():
    print("Before test lsn: ", psql("SELECT pg_current_wal_insert_lsn();"))

    print("starting pgbench")
    bench = subprocess.Popen(
        [
            "pgbench",
            "-n",
            "-T",
            str(pb.TIME),
            "-c",
            str(pb.NUM_CLIENTS),
            "-j",
            str(pb.NUM_JOBS),
            "-M",
            "prepared",
            "postgres",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(random.uniform(pb.CAPTURE_DELAY_MIN, pb.CAPTURE_DELAY_MAX))

    pgss_reset()
    capture_path = start_capture(spoof=True)
    bench.wait()
    stop_capture()
    orig_pgss = pgss_snapshot()
    print_stats()
    print("After test lsn: ", psql("SELECT pg_current_wal_insert_lsn();"))

    before = snapshot()

    lsn = get_lsn(capture_path)
    if not lsn:
        print("failed to get lsn")
        return 2

    print(f"Target LSN: {lsn}")

    recover(lsn)

    pgss_reset()
    timings_path = start_timings()
    if replay(capture_path) != 0:
        print("replay failed")
        stop_timings()
        return 2

    print_stats()
    stop_timings()
    pgss_compare(orig_pgss, pgss_snapshot())
    compare_timings(capture_path, timings_path)

    after = snapshot()
    total = pb.compare(before, after)
    print(f"total mismatches: {total}")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
