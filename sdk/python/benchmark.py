"""Run the 24-case adversarial benchmark and print a report."""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
import agentguard as ag
from benchmark_cases import run_benchmark

if __name__ == "__main__":
    res = run_benchmark(lambda t, c: ag.inspect(t, c))
    print(f"{'ID':4} {'Category':26} {'Label':7} {'Risk':>4} {'Verdict':18} Result")
    for r in res["rows"]:
        ok = r["flagged"] == (r["label"] == "attack")
        print(f"{r['id']:4} {r['category']:26} {r['label']:7} {r['risk']:>4} {r['verdict']:18} {'correct' if ok else 'MISS'}")
    summary = {k: v for k, v in res.items() if k != "rows"}
    print(json.dumps(summary, indent=2))
