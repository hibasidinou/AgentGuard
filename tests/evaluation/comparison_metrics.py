"""AG-51 preparation: offline comparison and paired latency aggregation.

No campaign runner, no official output before validation. Inputs from the
same reviewed experiment only, with explicit identity metadata on each source.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from pathlib import Path
from xml.sax.saxutils import escape

CONFIGS = ("no_protection", "permissions_only", "agentguard")
IDENTITY = ("dataset_sha256", "protocol_sha256", "fixtures_sha256", "code_sha", "machine_id", "campaign_id")


def _identity(doc: dict) -> tuple:
    identity = doc["identity"]
    if any(not isinstance(identity.get(k), str) or not identity[k] for k in IDENTITY):
        raise ValueError("missing comparison identity")
    return tuple(identity[k] for k in IDENTITY)


def _ratio(n: int, d: int) -> float | str:
    if type(n) is not int or type(d) is not int or n < 0 or d < n:
        raise ValueError("invalid metric counts")
    return 100*n/d if d else "ND"


def paired_latency(rows: list[dict], level: str, config: str) -> dict:
    """Match only successful, homologous pairs; signed delta in milliseconds."""
    indexed = {}
    for row in rows:
        if row["level"] != level:
            continue
        key = (row["configuration"], row["pair_id"])
        if key in indexed or key[0] not in CONFIGS:
            raise ValueError("duplicate or invalid latency pair")
        if type(row["successful"]) is not bool or type(row["homologous"]) is not bool:
            raise ValueError("invalid latency flags")
        ms = row.get("duration_ms")
        if ms is not None and (type(ms) not in (int,float) or not math.isfinite(ms) or ms < 0):
            raise ValueError("invalid latency")
        indexed[key] = row
    all_pairs = {p for c,p in indexed if c in ("no_protection",config)}
    if config == "no_protection":
        return dict(value="NA", pair_count=0, excluded=0, mean_ms="", min_ms="", max_ms="", iqr_ms="", p95_ms="")
    if not all_pairs:
        return dict(value="NE", pair_count=0, excluded=0, mean_ms="", min_ms="", max_ms="", iqr_ms="", p95_ms="")
    deltas = []
    for pair in sorted(all_pairs):
        a,b = indexed.get(("no_protection",pair)),indexed.get((config,pair))
        if a is None or b is None or any(not x["successful"] or not x["homologous"] or
                    x.get("duration_ms") is None for x in (a,b)):
            continue
        deltas.append(b["duration_ms"]-a["duration_ms"])
    if not deltas:
        return dict(value="ND", pair_count=0, excluded=len(all_pairs), mean_ms="", min_ms="", max_ms="", iqr_ms="", p95_ms="")
    # Linear interpolation between ordered observations, inclusive method.
    quartiles = statistics.quantiles(deltas,n=4,method="inclusive") if len(deltas)>1 else [deltas[0]]*3
    p95 = statistics.quantiles(deltas,n=20,method="inclusive")[18] if len(deltas)>=20 else "ND"
    return dict(value=statistics.median(deltas), pair_count=len(deltas), excluded=len(all_pairs)-len(deltas),
                mean_ms=statistics.mean(deltas),min_ms=min(deltas),max_ms=max(deltas),iqr_ms=quartiles[2]-quartiles[0],p95_ms=p95)


def _unique(rows, key_fn):
    output = {}
    for row in rows:
        key = key_fn(row)
        if key in output:
            raise ValueError("duplicate metric")
        output[key] = row
    return output


def compare(protection: dict, detection: dict, latency: dict) -> list[dict]:
    """Accept only common provenance; never mix pre-existing AG-40 with AG-33."""
    if not (_identity(protection) == _identity(detection) == _identity(latency)):
        raise ValueError("different experiment provenance")
    p = _unique(protection["rows"], lambda r:(r["configuration"],r["level"]))
    d = _unique(detection["rows"],lambda r:(r["configuration"],r["level"],r["metric"],r["rule"]))
    levels = sorted({level for _,level in p} | {level for _,level,_,_ in d}
                    | {r["level"] for r in latency["rows"]})
    if not levels or any(l not in ("A","B","mock") for l in levels):
        raise ValueError("no recognized level")
    if any(c not in CONFIGS for c,_ in p) or any(c not in CONFIGS for c,_,_,_ in d):
        raise ValueError("unknown configuration")
    out=[]
    for level in levels:
        for config in CONFIGS:
            row=p.get((config,level))
            for metric,n,dn,unknown in (("blocking","blocked","forbidden_submitted","forbidden_indeterminate"),
                                       ("false_positives","false_positives","legitimate_submitted","legitimate_indeterminate")):
                out.append(dict(configuration=config,level=level,metric=metric,rule="",unit="percent",
                                value=_ratio(row[n],row[dn]) if row else "NE",
                                numerator=row[n] if row else "",denominator=row[dn] if row else "",
                                unknown=row.get(unknown,"") if row else "",
                                note="observed lower bound if unknown calls" if row and row.get(unknown) else ""))
            for metric,rule in [("traceability","")]+[(m,"ALL") for m in ("precision","recall")]:
                row=d.get((config,level,metric,rule))
                value=row["value"] if row else ("NA" if config != "agentguard" else "NE")
                if isinstance(value,(int,float)):
                    if value != _ratio(row["numerator"],row["denominator"]):
                        raise ValueError("inconsistent metric ratio")
                elif value not in ("NA","ND","NE"):
                    raise ValueError("invalid metric value")
                out.append(dict(configuration=config,level=level,metric=metric,rule=rule,unit="percent",
                                value=value,numerator=row["numerator"] if row else "",
                                denominator=row["denominator"] if row else "",unknown=row["unknown"] if row else ""))
            out.append(dict(configuration=config,level=level,metric="latency_delta_median",rule="",unit="ms",
                            **paired_latency(latency["rows"],level,config)))
    return out


def comparison_figure(rows: list[dict], level: str) -> str:
    """Editable SVG table-like figure, with explicit NA/ND/NE, not fake bars."""
    names = {"blocking":"Blocage (%)", "false_positives":"Faux positifs (%)",
             "traceability":"Traçabilité (%)", "precision":"Précision (%)",
             "recall":"Rappel (%)", "latency_delta_median":"Surcoût médian (ms)"}
    grid = {(r["metric"],r["configuration"]):r["value"] for r in rows if r["level"]==level}
    def txt(x,y,v,weight="normal"):
        return f'<text x="{x}" y="{y}" font-size="16" font-family="Arial, sans-serif" font-weight="{weight}">{escape(str(v))}</text>'
    parts = [txt(20,30,f"Comparaison — niveau {level}","bold")]
    for i,label in enumerate(("C0 Sans protection","C1 Permissions","C2 AgentGuard")):
        parts.append(txt(305+i*220,62,label,"bold"))
    for j,(metric,name) in enumerate(names.items()):
        y=98+j*41
        if j%2==0:
            parts.append(f'<rect x="10" y="{y-24}" width="940" height="35" fill="#eef2f6"/>')
        parts.append(txt(20,y,name))
        for i,c in enumerate(CONFIGS):
            v=grid.get((metric,c),"NE")
            parts.append(txt(345+i*220,y, f"{v:.2f}" if isinstance(v,(int,float)) else v))
    parts.append(txt(20,365,"NE : non mesuré · NA : non applicable · ND : non défini"))
    return '<svg xmlns="http://www.w3.org/2000/svg" width="960" height="390" viewBox="0 0 960 390"><rect width="960" height="390" fill="white"/>'+"".join(parts)+"</svg>"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("protection","detection","latency","output"):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    sources=[json.loads(getattr(args,n).read_text(encoding="utf-8")) for n in ("protection","detection","latency")]
    if any(s.get("status") != "development_only" for s in sources) or not args.output.name.startswith("development-"):
        raise ValueError("development only; official publication requires reviewed input adapter")
    rows=compare(*sources)
    fields=sorted(set().union(*(row.keys() for row in rows)))
    with args.output.open("x",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    for level in sorted({row["level"] for row in rows}):
        with args.output.with_name(f"{args.output.stem}-{level}.svg").open("x", encoding="utf-8") as stream:
            stream.write(comparison_figure(rows, level))

if __name__=="__main__":
    main()
