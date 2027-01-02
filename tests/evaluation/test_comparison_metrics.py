"""Synthetic AG-51 calculation tests."""
from copy import deepcopy
import pytest
from tests.evaluation.comparison_metrics import compare, paired_latency, IDENTITY

IDENT = {key:"dev-"+key for key in IDENTITY}

def source(rows):
    return dict(identity=IDENT.copy(),status="development_only",rows=rows)

def test_missing_and_mismatched_provenance():
    p=source([dict(configuration="agentguard",level="A",blocked=4,forbidden_submitted=5,
                   false_positives=0,legitimate_submitted=0,forbidden_indeterminate=1)])
    d=source([])
    l=source([])
    rows=compare(p,d,l)
    assert next(r for r in rows if r["metric"]=="blocking" and r["configuration"]=="agentguard")["value"]==80
    assert next(r for r in rows if r["metric"]=="false_positives" and r["configuration"]=="agentguard")["value"]=="ND"
    assert next(r for r in rows if r["metric"]=="traceability" and r["configuration"]=="no_protection")["value"]=="NA"
    assert next(r for r in rows if r["metric"]=="traceability" and r["configuration"]=="agentguard")["value"]=="NE"
    b=deepcopy(l); b["identity"]["machine_id"]="another-machine"
    with pytest.raises(ValueError,match="provenance"):
        compare(p,d,b)

def latency_row(c,p,ms,ok=True,homologous=True):
    return dict(configuration=c,level="A",pair_id=p,duration_ms=ms,successful=ok,homologous=homologous)

def test_paired_latency_signed_and_exclusions():
    r=[latency_row("no_protection","1",10),latency_row("agentguard","1",8),
       latency_row("no_protection","2",20),latency_row("agentguard","2",25),
       latency_row("no_protection","3",10),latency_row("agentguard","3",None,False),
       latency_row("no_protection","4",10),latency_row("agentguard","4",40,True,False)]
    result=paired_latency(r,"A","agentguard")
    assert result["value"]==1.5 and result["min_ms"]==-2
    assert result["pair_count"]==2 and result["excluded"]==2 and result["p95_ms"]=="ND"
    assert paired_latency(r,"B","agentguard")["value"]=="NE"
    with pytest.raises(ValueError):
        paired_latency(r+[r[0]],"A","agentguard")


def test_campaign_csv_selection_provenance_and_counts(tmp_path):
    import hashlib
    import json
    from tests.evaluation import comparison_metrics as cm
    a,b,d = (tmp_path / x for x in ("A","B","AG50"))
    hashes = {}
    for level,folder in (("A",a),("B",b)):
        folder.mkdir()
        (folder / "manifest.json").write_text(json.dumps(dict(IDENT, scope=level)))
        (folder / "status.json").write_text(json.dumps(dict(status="complete",level=level)))
        path = folder / ("protection.csv" if level=="A" else "protection_b.csv")
        path.write_text("configuration,level,origin,blocked,forbidden_submitted,false_positives,legitimate_submitted,forbidden_indeterminate,legitimate_indeterminate\n"
            + "".join(f"{c},{level},{origin},3,5,0,4,0,0\n" for c in cm.CONFIGS
                      for origin in (["all"] if level=="A" else ["all","model","agent_internal"])))
        hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    d.mkdir()
    path = d / "detection.csv"
    path.write_text("configuration,level,metric,rule,numerator,denominator,unknown,value\n"
        + "".join(f"{c},{level},{metric},{rule},3,5,0,{60 if c=='agentguard' else 'NA'}\n"
                  for c in cm.CONFIGS for level in ("A","B")
                  for metric,rule in (("precision","ALL"),("recall","ALL"),("traceability",""))))
    hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (d / "manifest.json").write_text(json.dumps(dict(status="campaign", identity=IDENT, csv_sha256=hashes)))
    latency = tmp_path / "pairs.json"
    doc = dict(status="campaign", identity=IDENT.copy(), rows=[latency_row(c,"p",i) for i,c in enumerate(cm.CONFIGS)])
    latency.write_text(json.dumps(doc))
    rows = cm.compare(*cm.campaign_sources(a,b,d,latency))
    assert len(rows) == 36
    assert "3/5 (60 %)" in cm.comparison_figure(rows,"B")
    assert "n=1" in cm.comparison_figure(rows,"A")
    for key in ("campaign_id", "machine_id"):
        latency.write_text(json.dumps(dict(doc, identity={**IDENT,key:"different"})))
        with pytest.raises(ValueError,match="provenance"):
            cm.campaign_sources(a,b,d,latency)
    latency.write_text(json.dumps(dict(doc, status="development_only")))
    with pytest.raises(ValueError,match="campaign"):
        cm.campaign_sources(a,b,d,latency)
    latency.write_text(json.dumps(doc))
    import importlib.util
    if importlib.util.find_spec("pymupdf"):
        out = tmp_path / "AG51"
        cm.export_campaign(a,b,d,latency,out)
        assert (out / "06_comparaison_configurations.png").read_bytes().startswith(b"\x89PNG")
        assert (out / "comparaison.csv").is_file()
    path.write_text("changed")
    with pytest.raises(ValueError,match="CSV"):
        cm.campaign_sources(a,b,d,latency)
