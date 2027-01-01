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
