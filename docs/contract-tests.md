# Contract acceptance tests

Each security contract in `docs/contracts/` has acceptance tests. `scripts/contract_gate.py` runs every test listed here and fails if any is missing, skipped, marked as an expected failure or failing. A test in this table changes only through a contract commit.

| Contract | Test path | Test name |
|---|---|---|
| C1 | tests/contract/test_c1_revocation.py | test_revocation_before_dispatch_keeps_document_out_of_prompt |
| C1 | tests/contract/test_c1_revocation.py | test_revocation_during_generation_withholds_answer |
| C1 | tests/contract/test_c1_revocation.py | test_revocation_during_output_validation_withholds_answer |
| C1 | tests/contract/test_c1_revocation.py | test_deprovisioned_user_with_valid_token_is_rejected_on_next_request |
| C1 | tests/contract/test_c1_revocation.py | test_revocation_store_outage_fails_closed |
| C2 | tests/contract/test_c2_scim.py | test_scim_subset_supported_operations |
| C2 | tests/contract/test_c2_scim.py | test_scim_subset_rejects_unsupported_filters |
| C2 | tests/contract/test_c2_scim.py | test_scim_tenant_isolation |
| C3 | tests/contract/test_c3_retriever.py | test_grant_removed_during_paused_reingestion_reaches_no_model_input |
| C3 | tests/contract/test_c3_retriever.py | test_zero_hits_and_policy_failure_differ_only_in_audit |
| C3 | tests/contract/test_c3_retriever.py | test_confirmed_revocation_is_denied_and_unreadable_store_is_policy_failure |
| C4 | tests/contract/test_c4_retrieval_plan.py | test_forbidden_nearest_match_never_reaches_model |
| C4 | tests/contract/test_c4_retrieval_plan.py | test_ann_recall_at_5_matches_exact_authorized_search |
| C4 | tests/contract/test_c4_retrieval_plan.py | test_retrieval_latency_budget_on_100k_fixture |
| C5 | tests/contract/test_c5_audit.py | test_concurrent_appenders_with_rollback_form_one_chain |
| C5 | tests/contract/test_c5_audit.py | test_tampering_is_detected |
| C5 | tests/contract/test_c5_audit.py | test_deleting_checkpointed_tail_is_detected |
| C5 | tests/contract/test_c5_audit.py | test_audit_sink_failure_before_release_withholds_answer |
| C5 | tests/contract/test_c5_audit.py | test_audit_entries_hold_no_prompt_or_record_text |
| C6 | tests/contract/test_c6_guard.py | test_instruction_text_in_authorized_document_is_data_not_command |
| C6 | tests/contract/test_c6_guard.py | test_citation_to_unsupplied_chunk_withholds_answer |
| C6 | tests/contract/test_c6_guard.py | test_valid_citation_to_irrelevant_passage_fails_support_eval |
| C6 | tests/contract/test_c6_guard.py | test_claim_supported_by_two_chunks_cites_both |
| C6 | tests/contract/test_c6_guard.py | test_unanswerable_question_gets_no_answer_text_and_no_citations |
| C7 | tests/contract/test_c7_eval_floors.py | test_deterministic_run_meets_eval_floors |
| C7 | tests/contract/test_c7_eval_floors.py | test_classifier_splits_are_by_scenario_family |
| C7 | tests/contract/test_c7_eval_floors.py | test_report_lists_counts_and_leaks |
| C8 | tests/contract/test_c8_delivery.py | test_end_to_end_flow_links_model_input_decision_and_audit |
| C8 | tests/contract/test_c8_delivery.py | test_first_milestone_restricted_best_match_and_mid_generation_revoke |
| D1 | tests/contract/test_d1_encryption.py | test_distinctive_phrase_appears_only_in_permitted_stores |
| D1 | tests/contract/test_d1_encryption.py | test_interrupted_rotation_recovers_and_documents_stay_readable |
