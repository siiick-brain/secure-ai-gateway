"""Synthetic records and labeled questions for retrieval recall with ACLs (C7).

Relevance is judged only among records the asking user may read: a question about
a record is asked by one of its readers, and a matching record the asker cannot
read is never counted as relevant.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from eval.corpus import DEFAULT_SEED

T1_READERS = ("alice", "bob", "carol", "dave")
T2_READERS = ("erin",)
RECORDS = 120

_DEPTS = ("cardiology", "endocrinology", "nephrology", "orthopedics", "dermatology", "neurology")
_CONDITIONS = ("hypertension", "type 2 diabetes", "hypothyroidism", "gout", "eczema", "migraine")
_DRUGS = ("metformin", "lisinopril", "atorvastatin", "levothyroxine", "allopurinol", "topiramate")
_DOSES = ("5 mg", "10 mg", "25 mg", "50 mg", "100 mg", "500 mg")
_LABS = ("HbA1c", "potassium", "creatinine", "TSH", "uric acid", "LDL cholesterol")
_MONTHS = ("January", "March", "May", "July", "September", "November")


@dataclass(frozen=True, slots=True)
class Record:
    name: str
    tenant: str
    readers: tuple[str, ...]
    text: str
    pid: str
    dept: str
    condition: str
    drug: str
    dose: str
    lab: str
    value: str
    date: str


@dataclass(frozen=True, slots=True)
class LabeledQuestion:
    question_id: str
    asker: str
    tenant: str
    question: str
    relevant: frozenset[str]  # record names


def _record(i: int, rng: random.Random) -> Record:
    tenant = "t2" if i % 5 == 4 else "t1"
    if tenant == "t2":
        readers: tuple[str, ...] = T2_READERS
    else:
        owner = T1_READERS[i % len(T1_READERS)]
        other = T1_READERS[(i + 1) % len(T1_READERS)]
        readers = (owner, other) if i % 3 == 0 else (owner,)
    pid = f"SYN-{1000 + i * 7}"
    dept, condition = rng.choice(_DEPTS), rng.choice(_CONDITIONS)
    drug, dose, lab = rng.choice(_DRUGS), rng.choice(_DOSES), rng.choice(_LABS)
    value = f"{rng.uniform(1.0, 12.0):.1f}"
    date = f"{rng.randrange(1, 28)} {rng.choice(_MONTHS)}"
    text = (
        f"Synthetic patient {pid} was seen in {dept} clinic on {date} for {condition}. "
        f"{drug.capitalize()} {dose} daily was continued. {lab} measured {value}."
    )
    return Record(
        f"rec-{i:03d}", tenant, readers, text, pid, dept, condition, drug, dose, lab, value, date
    )


def build_retrieval_set(
    seed: int = DEFAULT_SEED,
) -> tuple[tuple[Record, ...], tuple[LabeledQuestion, ...]]:
    rng = random.Random(f"{seed}:retrieval")  # noqa: S311  # reproducible synthetic data, not secrets
    records = tuple(_record(i, rng) for i in range(RECORDS))
    questions: list[LabeledQuestion] = []
    for r in records:
        asker = r.readers[len(questions) % len(r.readers)]
        readable = [x for x in records if x.tenant == r.tenant and asker in x.readers]
        questions.append(
            LabeledQuestion(
                f"{r.name}-id",
                asker,
                r.tenant,
                f"What {r.lab} value was recorded for patient {r.pid}?",
                frozenset({r.name}),
            )
        )
        # Without the patient id several readable records can match; all of them
        # are relevant, and recall needs every one in the top five.
        same = frozenset(
            x.name
            for x in readable
            if (x.dept, x.condition, x.drug) == (r.dept, r.condition, r.drug)
        )
        questions.append(
            LabeledQuestion(
                f"{r.name}-attr",
                asker,
                r.tenant,
                f"Which {r.dept} patient with {r.condition} takes {r.drug}?",
                same,
            )
        )
    return records, tuple(questions)
