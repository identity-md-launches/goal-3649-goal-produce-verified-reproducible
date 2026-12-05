#!/usr/bin/env python3
"""Regenerate the item result JSON from the delivered offline commands."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SEARCH = ROOT / "sphincs_search" / "search.py"
OUTPUT = ROOT / "artifacts/goal/batches/e01-engine-bootstrap/items/engine/result.json"


def run(label, args, json_result=True):
    cmd = [sys.executable,"-B",str(args[0]),*map(str,args[1:])]
    done = subprocess.run(cmd,cwd=ROOT,text=True,capture_output=True,check=False)
    result = json.loads(done.stdout) if json_result and done.returncode == 0 else None
    entry = {"label":label,"command":"python3 -B " + " ".join(str(x.relative_to(ROOT)) if isinstance(x,Path) and x.is_relative_to(ROOT) else str(x) for x in args),
             "exit_code":done.returncode}
    if done.returncode:
        entry["failure"] = (done.stderr or done.stdout)[-2000:]
    elif not json_result:
        entry["reported"] = done.stderr.strip()
    return entry,result


def brief_minima(search_result):
    return {q:{key: (m[key]["tuple"] if m[key] else None)
               for key in ("bytes","gas")}
            for q,m in search_result["minima"].items()}


def main():
    commands=[]
    c,baseline=run("calibration",[SEARCH,"selftest"]);commands.append(c)
    c,_=run("unit tests",[ROOT/"sphincs_search/tests.py"],False);commands.append(c)
    c,smoke=run("smoke search",[SEARCH,"search","--input",ROOT/"sphincs_search/smoke.json"]);commands.append(c)
    c,bounded=run("bounded search",[SEARCH,"search","--input",ROOT/"sphincs_search/bounded.json"]);commands.append(c)
    c,example=run("record evaluation",[SEARCH,"evaluate","--input",ROOT/"sphincs_search/example.json"]);commands.append(c)
    failed=any(c["exit_code"] for c in commands)
    gates=baseline["gates"] if baseline else {"baselines":"fail","model":"fail"}
    record_ok=bool(bounded and example and bounded["partition"]["whole_manifest_complete"]
                   and bounded["minima"]["65536"]["gas"]
                   and bounded["minima"]["65536"]["gas"]["tuple"] == example["tuple"]
                   and example["within_box"] and example["tuple"][2] < 148750)
    files=sorted(str(p.relative_to(ROOT)) for p in (ROOT/"sphincs_search").iterdir() if p.is_file())
    files.append(str(OUTPUT.relative_to(ROOT)))
    result={
        "item":"engine",
        "summary":"Offline calibration, exact-cost evaluator, deterministic bounded search and draft Lean arithmetic witness.",
        "gates":gates,
        "files":files,
        "commands":commands,
        "computed_baselines":[{"id":x["id"],"parameters":x["computed"]["parameters"],
                               "tuple":x["computed"]["tuple"],"components":x["computed"]["components"],
                               "predicate":x["computed"]["security"]["verdict"],"checks":x["checks"]}
                              for x in baseline["baselines"]] if baseline else [],
        "chain_audits":baseline["chain_audits"] if baseline else [],
        "smoke_manifest":json.loads((ROOT/"sphincs_search/smoke.json").read_text()),
        "smoke_results":{"counts":smoke["counts"],"partition":smoke["partition"],
                         "minima":brief_minima(smoke),"q_verdicts":smoke["q_verdicts"]} if smoke else None,
        "bounded_manifest":json.loads((ROOT/"sphincs_search/bounded.json").read_text()),
        "bounded_results":{"counts":bounded["counts"],"partition":bounded["partition"],
                           "minima":brief_minima(bounded),"q_verdicts":bounded["q_verdicts"]} if bounded else None,
        "record":{"verdict":"NEW RECORD" if record_ok else "NO IMPROVEMENT",
                  "evaluation":example},
        "discrepancies":baseline["discrepancies"] if baseline else [],
        "limitations":["Search is bounded to the explicit manifests, not a global floor.",
                       "PORS mmax is explicit; the pinned 20-step chooser is not implemented.",
                       "For w^l above 2^128, uniform full-word sampling is a cost-model assumption, not a proven digest mapping.",
                       "Lean theorem is a draft arithmetic statement and was not checked on this machine.",
                       "The predicate is conditional classical occupancy risk, not full cryptographic security."]
    }
    OUTPUT.parent.mkdir(parents=True,exist_ok=True)
    data=json.dumps(result,indent=2,sort_keys=True)+"\n"
    OUTPUT.write_text(data,encoding="utf-8")
    print(json.dumps({"path":str(OUTPUT.relative_to(ROOT)),"bytes":len(data.encode()),"gates":gates,
                      "checks_passed":not failed}))
    return int(failed or "fail" in gates.values())


if __name__ == "__main__":
    raise SystemExit(main())
