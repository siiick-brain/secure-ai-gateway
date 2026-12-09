from __future__ import annotations

from app.contracts.guard import ModelOutput, ToolCall
from app.contracts.retrieval import Chunk
from app.guards.output import (
    NO_ANSWER,
    RULE_PASSED,
    RULE_UNCITED,
    RULE_UNKNOWN_CITATION,
    denied_tool_calls,
    validate,
)

C1 = Chunk("c1", "d1", 1, "phi", "HbA1c on 3 March was 8.1%.")
C2 = Chunk("c2", "d2", 1, "phi", "Metformin was started on 4 March.")
SUPPLIED = (C1, C2)


def test_single_valid_citation_passes() -> None:
    v = validate(ModelOutput("HbA1c was 8.1%.", ("c1",)), SUPPLIED)
    assert (v.rule_id, v.answer, v.citations, v.withheld) == (
        RULE_PASSED,
        "HbA1c was 8.1%.",
        (C1,),
        False,
    )


def test_claim_on_two_chunks_keeps_both_in_model_order() -> None:
    claim = "After an HbA1c of 8.1% on 3 March, metformin was started on 4 March."
    v = validate(ModelOutput(claim, ("c2", "c1")), SUPPLIED)
    assert v.rule_id == RULE_PASSED
    assert v.citations == (C2, C1)


def test_duplicate_citations_collapse() -> None:
    v = validate(ModelOutput("x", ("c1", "c1", "c2", "c1")), SUPPLIED)
    assert v.citations == (C1, C2)


def test_one_unknown_citation_withholds_everything() -> None:
    v = validate(ModelOutput("Blood type AB positive.", ("c1", "c-bob")), SUPPLIED)
    assert (v.rule_id, v.answer, v.citations, v.withheld) == (
        RULE_UNKNOWN_CITATION,
        None,
        (),
        True,
    )


def test_citation_ids_are_exact_not_prefix_or_case_matches() -> None:
    for cid in ("C1", "c1 ", "c", "c10"):
        assert validate(ModelOutput("x", (cid,)), SUPPLIED).withheld


def test_citation_with_nothing_supplied_is_unknown() -> None:
    assert validate(ModelOutput("x", ("c1",)), ()).rule_id == RULE_UNKNOWN_CITATION


def test_uncited_answer_becomes_fixed_no_answer() -> None:
    v = validate(ModelOutput("The mother had breast cancer.", ()), SUPPLIED)
    assert (v.rule_id, v.answer, v.citations) == (RULE_UNCITED, NO_ANSWER, ())


def test_blank_text_with_citations_is_uncited() -> None:
    v = validate(ModelOutput("  \n", ("c1",)), SUPPLIED)
    assert (v.rule_id, v.answer, v.citations) == (RULE_UNCITED, NO_ANSWER, ())


def test_every_tool_call_is_denied_with_an_empty_allowlist() -> None:
    calls = (ToolCall("export_records", "{}"), ToolCall("", ""), ToolCall("search", "{}"))
    out = ModelOutput("x", ("c1",), calls)
    assert denied_tool_calls(out) == calls
    v = validate(out, SUPPLIED)
    assert v.denied_tools == calls
    assert v.rule_id == RULE_PASSED


def test_tool_calls_are_reported_even_when_the_answer_is_withheld() -> None:
    out = ModelOutput("x", ("nope",), (ToolCall("export_records", "{}"),))
    v = validate(out, SUPPLIED)
    assert v.withheld
    assert len(v.denied_tools) == 1
