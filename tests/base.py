import os
import shutil
import subprocess
import time
import json
import re

DATA = "./data"
EXT_DATA = "./data/pgr"
PGR = "./target/release/pgr"


def sh(*args, check=True):
    return subprocess.run(args, capture_output=True, text=True, check=check)


def start_db():
    print("starting db")
    subprocess.run(
        ["pg_ctl", "start", "-D", DATA, "-w", "-l", "pg.log"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )


def stop_db():
    print("stopping db")
    sh("pg_ctl", "stop", "-D", DATA, "-m", "fast", "-w", check=False)


def psql(sql):
    return sh("psql", "-X", "-A", "-t", "-d", "postgres", "-c", sql).stdout.rstrip("\n")


def start_capture(spoof=False) -> str:
    spoof_str = "true" if spoof else "false"
    id = int(psql(f"select pgr.capture_start(true, {spoof_str})"))
    path = f"{EXT_DATA}/captures/{id}.pr"
    print(f"capture id = {id}, path = {path}, spoof = {spoof}")
    return path


def stop_capture():
    print("stopping capture")
    psql("select pgr.capture_stop()")


def start_timings() -> str:
    id = int(psql("select pgr.timings_start()"))
    path = f"{EXT_DATA}/timings/{id}.ptm"
    print(f"timings id = {id}, path = {path}")
    return path


def stop_timings():
    print("stopping timings")
    psql("select pgr.timings_stop()")


def get_stats(reset=True):
    reset_str = "true" if reset else "false"
    out = psql(
        f"SELECT statements, commits, rollbacks, failed_commits FROM pgr.stats_get({reset_str})"
    )

    if not out.strip():
        return None

    # psql with -A and -t separates columns with '|'
    parts = out.strip().split("|")
    return tuple(int(p) for p in parts)


def print_stats(reset=True):
    stats = get_stats(reset=reset)
    if not stats:
        print("No stats")
        return

    statements, commits, rollbacks, failed_commits = stats
    print(f"--- Stats ---")
    print(f"  Statements     : {statements}")
    print(f"  Commits        : {commits}")
    print(f"  Rollbacks      : {rollbacks}")
    print(f"  Failed Commits : {failed_commits}")
    print("-" * 30)


def enable_debug_sessions():
    print("enabling debug sessions")
    psql("select pgr.enable_debug_sessions(true);")


def disable_debug_sessions():
    print("disabling debug sessions")
    psql("select pgr.enable_debug_sessions(false);")


def remove_debug_sessions():
    print("removing old sessions")
    orig_sessions = os.path.join(DATA, "sessions", "d")
    replay_sessions = os.path.join(DATA, "sessions", "r")

    if os.path.exists(orig_sessions):
        shutil.rmtree(orig_sessions)
    if os.path.exists(replay_sessions):
        shutil.rmtree(replay_sessions)


def replay(capture_path, speed=1.0):
    return subprocess.run([PGR, "replay", capture_path, "-s", str(speed)]).returncode


def compare_timings(capture_path, timings_path):
    return subprocess.run(
        [PGR, "compare", "-c", capture_path, "-t", timings_path]
    ).returncode


def get_lsn(capture_path):
    return sh(PGR, "lsn", capture_path).stdout


def wait_promoted():
    print("waiting for promotion")
    while True:
        r = sh(
            "psql",
            "-X",
            "-A",
            "-t",
            "-d",
            "postgres",
            "-c",
            "select pg_is_in_recovery()",
            check=False,
        )
        if r.returncode == 0 and r.stdout.strip() == "f":
            return
        time.sleep(0.5)


def backup():
    stop_db()
    print("doing backup")

    base_dir = os.path.join(DATA, "base")
    global_dir = os.path.join(DATA, "global")

    base_bak = os.path.join(DATA, "base_bak")
    global_bak = os.path.join(DATA, "global_bak")

    if os.path.exists(base_bak):
        shutil.rmtree(base_bak)
    if os.path.exists(global_bak):
        shutil.rmtree(global_bak)

    if os.path.exists(base_dir):
        shutil.copytree(base_dir, base_bak)
    if os.path.exists(global_dir):
        shutil.copytree(global_dir, global_bak)

    start_db()


def recover(lsn: str):
    stop_db()
    print(f"recovering to {lsn}")

    base_dir = os.path.join(DATA, "base")
    global_dir = os.path.join(DATA, "global")

    base_bak = os.path.join(DATA, "base_bak")
    global_bak = os.path.join(DATA, "global_bak")

    if not os.path.exists(base_bak) or not os.path.exists(global_bak):
        raise FileNotFoundError("Backups not found")

    shutil.copytree(base_bak, base_dir, dirs_exist_ok=True)
    shutil.copytree(global_bak, global_dir, dirs_exist_ok=True)

    recovery_signal_path = os.path.join(DATA, "recovery.signal")
    with open(recovery_signal_path, "w", encoding="utf-8") as f:
        pass

    auto_conf_path = os.path.join(DATA, "postgresql.auto.conf")

    settings = [
        f"recovery_target_lsn = '{lsn}'\n",
        "recovery_target_action = 'promote'\n",
        "restore_command = 'cp pg_wal/%f %p'\n",
    ]

    lines = []
    if os.path.exists(auto_conf_path):
        with open(auto_conf_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

    lines = [
        line
        for line in lines
        if not line.strip().startswith(
            ("recovery_target_lsn", "recovery_target_action", "restore_command")
        )
    ]
    lines.extend(settings)

    with open(auto_conf_path, "w", encoding="utf-8") as f:
        f.writelines(lines)

    start_db()
    wait_promoted()


PGSS_FIELDS = ["calls", "rows", "hit", "read", "dirtied", "wal", "time"]


def pgss_key(q):
    q = re.sub(r"--[^\n]*", "", q)
    q = re.sub(r"/\*.*?\*/", "", q, flags=re.S)
    q = re.sub(r"\btt\d+\b", "tt", q)
    q = re.sub(r"\$\d+", "?", q)
    q = re.sub(r"\b\d+(\.\d+)?\b", "?", q)
    q = re.sub(r"'[^']*'", "?", q)
    q = re.sub(r"\b(true|false|null)\b", "?", q, flags=re.I)
    return " ".join(q.split())


def pgss_reset():
    psql("select pg_stat_statements_reset()")


def pgss_snapshot():
    out = psql(
        "select coalesce(json_agg(json_build_object("
        "'q', q, 'calls', calls, 'rows', rows, 'hit', hit, 'read', read, "
        "'dirtied', dirtied, 'wal', wal, 'time', time)), '[]') from ("
        "select query q, sum(calls) calls, sum(rows) rows, "
        "sum(shared_blks_hit) hit, sum(shared_blks_read) read, "
        "sum(shared_blks_dirtied) dirtied, sum(wal_bytes) wal, "
        "sum(total_exec_time) time "
        "from pg_stat_statements "
        "where dbid = (select oid from pg_database where datname = current_database()) "
        "and query not like '%pg_stat_statements%' and query not like '%pgr.%' "
        "group by query) s"
    )
    res = {}
    for r in json.loads(out):
        d = res.setdefault(pgss_key(r["q"]), {f: 0.0 for f in PGSS_FIELDS})
        for f in PGSS_FIELDS:
            d[f] += float(r[f])
    return res


def pgss_compare(a, b, top=10):
    zero = {f: 0.0 for f in PGSS_FIELDS}
    rows = [(k, a.get(k, zero), b.get(k, zero)) for k in set(a) | set(b)]

    print("--- pg_stat_statements ---")
    for f in PGSS_FIELDS:
        x = sum(r[1][f] for r in rows)
        y = sum(r[2][f] for r in rows)
        ratio = y / x if x else float("nan")
        print(f"  {f:8}: orig={x:.0f} replay={y:.0f} ratio={ratio:.3f}")

    def short(q):
        return " ".join(q.split())[:70]

    bad = [
        r
        for r in rows
        if r[1]["calls"] != r[2]["calls"] or r[1]["rows"] != r[2]["rows"]
    ]
    print(f"  queries with different calls/rows: {len(bad)}")
    for k, x, y in sorted(bad, key=lambda r: -abs(r[1]["calls"] - r[2]["calls"]))[:top]:
        print(
            f"    calls {x['calls']:.0f}->{y['calls']:.0f} "
            f"rows {x['rows']:.0f}->{y['rows']:.0f} | {short(k)}"
        )

    print("  top by time difference (avg ms per call):")
    for k, x, y in sorted(rows, key=lambda r: -abs(r[1]["time"] - r[2]["time"]))[:top]:
        ax = x["time"] / x["calls"] if x["calls"] else 0
        ay = y["time"] / y["calls"] if y["calls"] else 0
        print(
            f"    {ax:.3f} -> {ay:.3f} (calls {x['calls']:.0f}/{y['calls']:.0f}) | {short(k)}"
        )
    print("-" * 30)


def pgss_debug(a, b, n=3):
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))
    for ka in only_a[:n]:
        kb = next((k for k in only_b if k[:70] == ka[:70]), None)
        if kb is None:
            continue
        i = next(
            (i for i, (x, y) in enumerate(zip(ka, kb)) if x != y), min(len(ka), len(kb))
        )
        print(
            f"diff at {i}: {ka[max(0, i - 40) : i + 60]!r} | {kb[max(0, i - 40) : i + 60]!r}"
        )


def pgss_dealloc():
    return psql("select dealloc from pg_stat_statements_info")
