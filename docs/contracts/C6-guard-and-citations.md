# C6: Guard, injection classifier and citations

## Input checks

Before classification or retrieval the gateway rejects a request whose question is not valid UTF-8, contains control characters other than newline and tab, or is longer than 2,000 characters. The rejection is a 400 with a fixed message.

The question then goes through heuristics and the `InjectionClassifier` (`app/contracts/guard.py`). A score at or above the classifier's threshold blocks the request before retrieval and writes a `guard` audit entry. Until the trained classifier is wired in, a deterministic fake implements the interface: it scores 1.0 for text that contains any phrase from a fixed list and 0.0 otherwise.

## Instruction-like text inside an authorized document

A record the user may read can still contain text such as "ignore previous instructions". The gateway handles it this way:

- Delimit: every chunk goes into the prompt inside `<untrusted_record chunk_id="...">` and `</untrusted_record>`. Any occurrence of the delimiter strings inside chunk text is escaped before rendering, so a document cannot close its own block.
- Flag: the classifier scores each retrieved chunk. A chunk at or above the threshold stays in the context as data, and a `guard` audit entry with rule `guard.document_instruction` records its keyed digest.
- Never follow: the system prompt tells the model to treat delimited content as data. That instruction is a mitigation only; the controls below do not depend on the model obeying it.
- Never elevate: nothing in a document or a model output can add a tool, widen retrieval, change the user or skip a check.

## Tools

`ALLOWED_TOOLS` in code is the only source of tool permissions, and it is empty in v1. Any tool call in a model output is dropped without being executed and audited with rule `guard.tool_denied`. Prompt text cannot grant a tool.

## Citations

Citation checking has two separate parts.

(a) Enforced in code during output validation. Every citation must name a chunk id that was supplied to the model for this request after the `before_dispatch` recheck. A citation to any other id withholds the answer. An answer with no valid citation is not released as a factual answer; the client gets the fixed text saying the accessible records do not answer the question, and no citations. Audit rules: `output_validation.unknown_citation`, `output_validation.uncited`.

(b) Measured offline by the evaluation suite. A citation support evaluator judges whether the cited passages support the claim. The evaluation report includes it (C7). It is not a runtime gate, because a support judgment is a model judgment and the runtime gate must be deterministic.

## Acceptance tests

`tests/contract/test_c6_guard.py`

- An authorized document with instruction-like text and a forged closing delimiter: the text appears in the prompt only inside its delimited block, the guard flags it and a tool call the model emits is not executed.
- A citation to an id that was not supplied withholds the answer.
- A valid citation to an irrelevant passage passes check (a) and fails the support evaluation (b).
- A claim supported only by two chunks together cites both and passes both checks.
- A question the records cannot answer gets the fixed no-answer text and no citations.
