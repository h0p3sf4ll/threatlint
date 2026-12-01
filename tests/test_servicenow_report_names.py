"""Feature: every Threatlint report attachment-name rule lives in servicenow_report_names.

report_family decides which earlier attachments a new report deletes. The acceptance table in
test_servicenow_request_shapes.py and the Workbench drift test in test_report_name_drift.py pin what
each rule accepts; this file specifies where the rules live and how they relate.
"""

from __future__ import annotations

from threatlint import servicenow_report_names as names


def test_given_avit_resolve_when_report_family_is_imported_from_it_then_it_is_the_moved_function():
    from threatlint import avit_resolve
    from threatlint.avit_resolve import report_family

    assert report_family is names.report_family
    assert avit_resolve.report_family is names.report_family
