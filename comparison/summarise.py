#!/usr/bin/env python3
"""Tables from the runner's JSON: python3 summarise.py results/dev [more dirs]."""
import json
import pathlib
import sys

SETUP = ("fund role account", "fund private account")


def r0vm_samples(d):
    """(epoch ms, pid, KiB) lines from a sampler of the r0vm prover process,
    if the results directory or its parent has one (r0vm-rss.log)."""
    for f in (pathlib.Path(d) / "r0vm-rss.log", pathlib.Path(d).parent / "r0vm-rss.log"):
        if f.exists():
            return [tuple(int(x) for x in line.split()) for line in f.read_text().split("\n") if line.strip()]
    return []


def r0vm_peaks(r, samples):
    """The r0vm peak RSS in MiB over each proof's window. A proof starts
    `wall_ms` before its block's timestamp and lasts `prove_ms`."""
    if not samples:
        return {}
    by_label, peaks = {}, {}
    for t in r["transactions"]:
        by_label.setdefault(t["label"], []).append(t)
    seen = {}
    for i, s in enumerate(r["proving"]):
        n = seen.get(s["label"], 0)
        seen[s["label"]] = n + 1
        txs = by_label.get(s["label"], [])
        if n >= len(txs) or not txs[n].get("block_timestamp_ms"):
            continue
        start = txs[n]["block_timestamp_ms"] - txs[n]["wall_ms"]
        window = [kib for ms, _, kib in samples if start - 1000 <= ms <= start + s["prove_ms"] + 1000]
        if window:
            peaks[i] = max(window) / 1024
    return peaks


def runs(dirs):
    for d in dirs:
        for p in sorted(pathlib.Path(d).glob("run-*.json")):
            yield p, json.loads(p.read_text())


def main():
    dirs = sys.argv[1:]
    out = []
    out.append("| design | mode | path | outcome | txs | bytes | gas_exec | gas_stor | fee |")
    out.append("|---|---|---|---|---|---|---|---|---|")
    detail = []
    for p, r in runs(dirs):
        txs = [t for t in r["transactions"] if not t["label"].startswith(SETUP)]
        tot = lambda k: sum(t[k] for t in txs)
        outcome = r["outcome"] if r["outcome"] == "completed" else "FAILED: " + r["outcome"][8:140]
        out.append(
            f"| {r['design']} | {r['mode']} | {r['path']} | {outcome} | {len(txs)} | {tot('tx_bytes')} | "
            f"{tot('gas_exec')} | {tot('gas_stor')} | {tot('fee_base') + tot('tip')} |"
        )
        detail.append(f"\n### {r['design']} mode {r['mode']} {r['path']} ({p.parent.name})\n")
        detail.append("| tx | kind | ok | bytes | gas_exec | gas_stor | fee |")
        detail.append("|---|---|---|---|---|---|---|")
        for t in txs:
            detail.append(
                f"| {t['label']} | {t['kind']} | {t['success']} | {t['tx_bytes']} | {t['gas_exec']} | "
                f"{t['gas_stor']} | {t['fee_base'] + t['tip']} |"
            )
        for n in r["notes"]:
            detail.append(f"\n* {n}")
        if r.get("proving"):
            peaks = r0vm_peaks(r, r0vm_samples(p.parent))
            detail.append("\n| proved | dev mode | prove ms | prover (r0vm) peak RSS MiB | runner peak RSS MiB | tx bytes |")
            detail.append("|---|---|---|---|---|---|")
            for i, s in enumerate(r["proving"]):
                peak = f"{peaks[i]:.0f}" if i in peaks else "-"
                detail.append(
                    f"| {s['label']} | {s['dev_mode']} | {s['prove_ms']} | {peak} | {s['peak_rss_mib']:.0f} | {s['tx_bytes']} |"
                )
        scan = r.get("scan")
        if scan:
            detail.append("\nObserver scan, values found per transaction:\n")
            for t in scan["transactions"]:
                if t["system"]:
                    continue
                detail.append(
                    f"* {t['kind']} root={t['root_program']} tag={t['root_tag']} sigs={t['witness_entries']} "
                    f"actors={len(t['public_actors'])} private_actions={t['private_actions']} "
                    f"publications={t['async_publications']} bindings={t['recovery_bindings']} "
                    f"validity={t['validity'] or '-'}: {', '.join(t['found']) or 'nothing'}"
                )
            for s in scan["state"]:
                detail.append(f"* state of {s['label']} (exists={s['exists']}): {', '.join(s['found']) or 'nothing'}")
            detail.append(f"* never seen: {', '.join(scan['unseen'])}")
    print("\n".join(out + detail))


if __name__ == "__main__":
    main()
