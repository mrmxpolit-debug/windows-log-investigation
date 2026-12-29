from src.detections.exports import spreadsheet_cell
from src.detections.engine import load_rule_from_file, _bounded_rule
import pytest

@pytest.mark.parametrize("value", ["=1+1", " +1", "-1", "@SUM(1,2)", "\tplain", "\rplain", "\nplain", "\ufeff=1"])
def test_spreadsheet_formula_cell(value):
    assert spreadsheet_cell(value) == "'" + value

def test_safe_normal_cell():
    assert spreadsheet_cell("host-01") == "host-01"

def test_oversized_and_cyclic_rules_rejected(tmp_path):
    rule=tmp_path/"rule.yaml";rule.write_text("x"*(1024*1024+1))
    assert load_rule_from_file(str(rule)) is None
    rule.write_text("self: &cycle {self: *cycle}")
    assert load_rule_from_file(str(rule)) is None
    cyclic={};cyclic["self"]=cyclic
    with pytest.raises(ValueError,match="Cyclic"):
        _bounded_rule(cyclic)
