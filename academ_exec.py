
"""
Measurement study: exposed credentials in public academic GitHub repositories.
 
Pipeline (run the steps in order):
    python academic_secrets_study.py collect   # search GitHub, filter, save candidates.csv
    python academic_secrets_study.py sample    # seeded random shuffle -> shuffled_order.csv
    python academic_secrets_study.py scan      # clone + gitleaks each repo, delete clone
    python academic_secrets_study.py summary   # aggregate statistics + false-positive sheet
 
Requirements: Python 3.8+, git, GitHub CLI (`gh auth login` done), gitleaks on PATH.
 
Ethics: gitleaks runs with --redact, so secrets are never written to disk.
Only rule IDs, file paths and commit hashes are kept. Report aggregates only,
and do not publish repo names or any finding details.
"""
 
import argparse
import csv
import json
import math
import os
import random
import shutil
import stat
import subprocess
import time
from collections import Counter
from pathlib import Path
 
# ----------------------------- CONFIG --------------------------------------
TOPICS = ["research", "thesis", "academic research"]      # one search per topic (topics are ANDed if combined)
YEARS = range(2016, 2027)                                 # split by creation year to stay under the 1000-result cap
MIN_SIZE_KB = 10                                          # skip near-empty repos
MAX_SIZE_KB = 500_000                                     # skip very large repos (state this in your limitations)
SAMPLE_SIZE = 70
SEED = 42                                                 # keep fixed so the sample is reproducible
FP_CHECK_SIZE = 10                                        # findings to hand-check for false-positive rate
 
WORKDIR = Path("study_data")
CLONE_DIR = WORKDIR / "clones"
CANDIDATES = WORKDIR / "candidates.csv"
SHUFFLED = WORKDIR / "shuffled_order.csv"
EXCLUDED = WORKDIR / "excluded.txt"  # optional: one owner/name per line, for manual exclusions
RESULTS = WORKDIR / "results.csv"
FINDINGS = WORKDIR / "findings.csv"
FUNNEL = WORKDIR / "funnel.json"
TMP_REPORT = WORKDIR / "tmp_report.json"
# ---------------------------------------------------------------------------
 
 
def run(cmd, timeout=None, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
 
 
def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))
 
 
def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
 
 
def append_csv(path, row, fields):
    new = not path.exists()
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerow(row)
 
 
# ------------------------------ collect ------------------------------------
def collect():
    WORKDIR.mkdir(exist_ok=True)
    seen = {}
    funnel = Counter()
    for topic in TOPICS:
        for year in YEARS:
            cmd = [
                "gh", "search", "repos",
                "--topic", topic,
                "--created", f"{year}-01-01..{year}-12-31",
                "--archived=false",
                "--include-forks=false",
                "--size", f"{MIN_SIZE_KB}..{MAX_SIZE_KB}",
                "--limit", "1000",
                "--json", "fullName,size,isFork,isArchived,createdAt,language,stargazersCount",
            ]
            r = run(cmd)
            if r.returncode != 0:
                print(f"[!] search failed for topic={topic} year={year}: {r.stderr.strip()}")
                continue
            items = json.loads(r.stdout or "[]")
            if len(items) >= 1000:
                print(f"[!] topic={topic} year={year} hit the 1000-result cap; "
                      f"results are truncated (split further, e.g. by language)")
            funnel["returned_by_search"] += len(items)
            for it in items:
                if it["isFork"] or it["isArchived"]:
                    continue
                seen.setdefault(it["fullName"], it)
            print(f"topic={topic} year={year}: {len(items)} results, {len(seen)} unique so far")
            time.sleep(2)  # stay under the search API rate limit (30 requests/min)
 
    funnel["unique_candidates"] = len(seen)
    funnel["collected_on"] = time.strftime("%Y-%m-%d")
    rows = [
        {
            "fullName": n,
            "size_kb": v["size"],
            "language": v.get("language") or "",
            "created": v["createdAt"][:10],
            "stars": v["stargazersCount"],
        }
        for n, v in sorted(seen.items())
    ]
    write_csv(CANDIDATES, rows, ["fullName", "size_kb", "language", "created", "stars"])
    FUNNEL.write_text(json.dumps(dict(funnel), indent=2))
    print(f"\nSaved {len(rows)} unique candidates to {CANDIDATES}")
 
 
# ------------------------------ sample -------------------------------------
def sample():
    rows = read_csv(CANDIDATES)
    rows.sort(key=lambda r: r["fullName"])  # deterministic input order
    random.Random(SEED).shuffle(rows)
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    write_csv(SHUFFLED, rows, ["rank", "fullName", "size_kb", "language", "created", "stars"])
    print(f"Shuffled {len(rows)} candidates with seed {SEED} -> {SHUFFLED}")
    print(f"The scan step will use the first {SAMPLE_SIZE} (after any exclusions).")
    print("Inspect the top of the list; if a repo is clearly not academic, add it to "
          f"{EXCLUDED} and it will be replaced by the next one in order.")
 
 
# ------------------------------- scan --------------------------------------
def _rm_readonly(func, path, _exc):
    os.chmod(path, stat.S_IWRITE)
    func(path)
 
 
def scan_one(name):
    dest = CLONE_DIR / name.replace("/", "__")
    row = {"repo": name, "status": "ok", "commits": 0, "findings": 0, "rules": ""}
    try:
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")  # never hang on a credential prompt
        r = run(["git", "clone", "--quiet", f"https://github.com/{name}.git", str(dest)],
                timeout=900, env=env)
        if r.returncode != 0:
            row["status"] = "clone_failed"
            return row
 
        c = run(["git", "-C", str(dest), "rev-list", "--count", "HEAD"])
        if c.returncode == 0 and c.stdout.strip().isdigit():
            row["commits"] = int(c.stdout.strip())
 
        if TMP_REPORT.exists():
            TMP_REPORT.unlink()
        flags = ["--report-format", "json", "--report-path", str(TMP_REPORT),
                 "--redact", "--no-banner", "--exit-code", "0"]
        r = run(["gitleaks", "git", *flags, str(dest)], timeout=1800)
        if r.returncode != 0 and "unknown command" in (r.stderr or "").lower():
            r = run(["gitleaks", "detect", "--source", str(dest), *flags], timeout=1800)  # older versions
        if r.returncode != 0:
            row["status"] = "scan_failed"
            return row
 
        text = TMP_REPORT.read_text(encoding="utf-8") if TMP_REPORT.exists() else ""
        findings = json.loads(text) if text.strip() else []
        findings = findings or []
        row["findings"] = len(findings)
        row["rules"] = ";".join(f"{k}:{v}" for k, v in
                                Counter(f["RuleID"] for f in findings).items())
        for f in findings:  # no secret values are stored (--redact)
            append_csv(FINDINGS, {
                "repo": name, "rule": f["RuleID"], "file": f.get("File", ""),
                "commit": f.get("Commit", ""), "line": f.get("StartLine", ""),
            }, ["repo", "rule", "file", "commit", "line"])
        return row
    except subprocess.TimeoutExpired:
        row["status"] = "timeout"
        return row
    finally:
        shutil.rmtree(dest, onerror=_rm_readonly, ignore_errors=False) if dest.exists() else None
 
 
def scan():
    CLONE_DIR.mkdir(parents=True, exist_ok=True)
    order = read_csv(SHUFFLED)
    excluded = set()
    if EXCLUDED.exists():
        excluded = {l.strip() for l in EXCLUDED.read_text().splitlines() if l.strip()}
    targets = [r["fullName"] for r in order if r["fullName"] not in excluded][:SAMPLE_SIZE]
 
    done = {r["repo"] for r in read_csv(RESULTS)} if RESULTS.exists() else set()
    fields = ["repo", "status", "commits", "findings", "rules"]
    for i, name in enumerate(targets, 1):
        if name in done:
            continue  # resume support
        print(f"[{i}/{len(targets)}] {name}")
        row = scan_one(name)
        append_csv(RESULTS, row, fields)
        print(f"    -> {row['status']}, {row['findings']} findings")
 
 
# ------------------------------ summary ------------------------------------
def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (centre - half, centre + half)
 
 
def summary():
    rows = read_csv(RESULTS)
    status = Counter(r["status"] for r in rows)
    ok = [r for r in rows if r["status"] == "ok"]
    leaking = [r for r in ok if int(r["findings"]) > 0]
    n, k = len(ok), len(leaking)
    lo, hi = wilson(k, n)
 
    print("== Scan outcomes ==")
    for s, c in status.items():
        print(f"  {s}: {c}")
    print(f"\n Main result ")
    print(f"  Repos scanned successfully: {n}")
    print(f"  Repos with at least one finding: {k} ({100 * k / n:.1f}%)" if n else "  No data")
    print(f"  95% CI (Wilson): {100 * lo:.1f}% - {100 * hi:.1f}%")
 
    per_rule = Counter()
    for r in leaking:
        for item in r["rules"].split(";"):
            per_rule[item.split(":")[0]] += 1
    print("\n== Repos affected, by rule (top 15) ==")
    for rule, c in per_rule.most_common(15):
        print(f"  {rule}: {c} repos ({100 * c / n:.1f}%)")
 
    if FINDINGS.exists():
        findings = read_csv(FINDINGS)
        random.Random(SEED).shuffle(findings)
        sheet = findings[:FP_CHECK_SIZE]
        for f in sheet:
            f["true_positive"] = ""  # fill in by hand: yes / no
        out = WORKDIR / "fp_check_sheet.csv"
        write_csv(out, sheet, ["repo", "rule", "file", "commit", "line", "true_positive"])
        print(f"\nWrote {len(sheet)} random findings to {out} for manual false-positive checking.")
        print("Open each file at that commit, judge whether it is a real credential, "
              "and never use any credential.")
 
 
# ------------------------------- main --------------------------------------
if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("step", choices=["collect", "sample", "scan", "summary"])
    {"collect": collect, "sample": sample, "scan": scan, "summary": summary}[p.parse_args().step]()