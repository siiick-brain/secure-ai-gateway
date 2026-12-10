"""Deterministic synthetic clinical records.

Every record is invented from small word lists and a seeded generator. Patients
appear only as opaque codes such as PT-004512, never as names, dates of birth or
addresses, so no fixture can describe a real person.
"""

from __future__ import annotations

import random
from collections.abc import Iterator
from dataclasses import dataclass

DEFAULT_SEED = 20261209

SPECIALTIES: dict[str, tuple[str, ...]] = {
    "cardiology": ("hypertension", "arrhythmia", "angina", "cardiomyopathy", "murmur"),
    "dermatology": ("eczema", "psoriasis", "melanoma", "rosacea", "urticaria"),
    "endocrinology": ("diabetes", "hypothyroidism", "osteoporosis", "obesity", "adrenal"),
    "gastroenterology": ("colitis", "reflux", "pancreatitis", "cirrhosis", "ulcer"),
    "nephrology": ("nephropathy", "dialysis", "proteinuria", "nephrolithiasis", "cysts"),
    "neurology": ("migraine", "epilepsy", "neuropathy", "parkinsonism", "stroke"),
    "oncology": ("lymphoma", "carcinoma", "leukemia", "sarcoma", "myeloma"),
    "orthopedics": ("fracture", "arthritis", "tendinopathy", "scoliosis", "dislocation"),
    "pulmonology": ("asthma", "emphysema", "fibrosis", "pneumonia", "apnea"),
    "psychiatry": ("depression", "anxiety", "insomnia", "bipolar", "adhd"),
    "rheumatology": ("lupus", "gout", "vasculitis", "sjogren", "myositis"),
    "urology": ("prostatitis", "incontinence", "cystitis", "hematuria", "stricture"),
}

# Ten sections, one chunk each, so every record has exactly ten chunks.
SECTIONS = (
    "history",
    "medications",
    "allergies",
    "vitals",
    "labs",
    "imaging",
    "assessment",
    "plan",
    "followup",
    "education",
)

FINDINGS = tuple(
    """
    elevated reduced stable improving worsening intermittent persistent mild moderate
    severe acute chronic bilateral unilateral proximal distal tender swollen pale flushed
    tachycardia bradycardia fever cough dyspnea fatigue nausea dizziness rash pruritus
    edema pain stiffness numbness tremor weakness wheeze crackles murmur gallop bruit
    troponin creatinine potassium sodium glucose hemoglobin platelets albumin bilirubin
    lipase ferritin cortisol thyroxine lactate calcium magnesium phosphate urate ammonia
    radiograph ultrasound tomography resonance echocardiogram biopsy endoscopy spirometry
    electrocardiogram angiogram metformin lisinopril atorvastatin warfarin apixaban insulin
    levothyroxine prednisone methotrexate omeprazole albuterol sertraline gabapentin
    furosemide amlodipine allopurinol tamsulosin penicillin sulfonamide latex peanut
    shellfish iodine referral counselling exercise diet smoking alcohol adherence
    titration taper monitoring screening vaccination physiotherapy rehabilitation
    """.split()
)


@dataclass(frozen=True, slots=True)
class SyntheticRecord:
    record_id: str
    specialty: str
    condition: str
    sections: tuple[str, ...]


def section_text(
    record_id: str, specialty: str, condition: str, ordinal: int, findings: tuple[str, ...]
) -> str:
    section = SECTIONS[ordinal % len(SECTIONS)]
    return (
        f"{specialty.capitalize()} record {record_id}, {section} section. "
        f"Condition {condition}. Findings: {', '.join(findings)}. "
        f"Entry {record_id}-{ordinal:02d}."
    )


def generate_records(count: int, seed: int = DEFAULT_SEED) -> Iterator[SyntheticRecord]:
    """Yield count records. The same seed always yields the same records."""
    rng = random.Random(seed)  # noqa: S311  # reproducible fixture, not a secret
    specialties = sorted(SPECIALTIES)
    for index in range(count):
        specialty = rng.choice(specialties)
        condition = rng.choice(SPECIALTIES[specialty])
        record_id = f"PT-{index:06d}"
        sections = tuple(
            section_text(record_id, specialty, condition, ordinal, tuple(rng.sample(FINDINGS, 3)))
            for ordinal in range(len(SECTIONS))
        )
        yield SyntheticRecord(record_id, specialty, condition, sections)
