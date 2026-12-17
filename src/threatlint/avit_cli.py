"""AVIT command arguments, authentication prompts, and cleanup/error dispatch."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from threatlint import servicenow as sn
from threatlint.avit_report import ResolveError


def add_resolve_parsers(actions) -> None:
    checkout = actions.add_parser(
        "checkout",
        help="Clone the repository and branch named in the AVIT (SCM Tool, Organization, Project, Repository, Branch)",
    )
    checkout.add_argument("number", metavar="AVIT")
    checkout.add_argument("--dir", required=True, help="Empty directory to clone into")
    sn.add_avit_arguments(checkout)
    semgrep = actions.add_parser(
        "semgrep",
        help="Re-run the Semgrep triage for an AVIT already closed as a false positive by Threatlint",
    )
    semgrep.add_argument("number", metavar="AVIT")
    semgrep.add_argument(
        "--line",
        type=int,
        help="Original scanner line when the AVIT omits it (prefers an exact match)",
    )
    semgrep.add_argument(
        "--semgrep-deployment",
        help="Semgrep deployment ID or slug (default: THREATLINT_SEMGREP_DEPLOYMENT, org.json, or the token's only deployment)",
    )
    semgrep.add_argument(
        "--semgrep-rule-hash-id", help="Authoritative ruleHashId for Secrets-product correlation"
    )
    semgrep.add_argument(
        "--report", help="FP report with a **Tuned rule** block: also tune the rule (SAST/Secrets)"
    )
    semgrep.add_argument(
        "--checkout",
        help="The AVIT checkout, to validate the tuned rule against the flagged file (deleted afterwards)",
    )
    sn.add_avit_arguments(semgrep)
    note = actions.add_parser(
        "note",
        help="Add a work note to an AVIT without changing its state (e.g. why it could not be reviewed)",
    )
    note.add_argument("number", metavar="AVIT")
    note.add_argument("--message", required=True, help="Work note text")
    note.add_argument("--yes", action="store_true", help="Apply without prompting")
    sn.add_avit_arguments(note)
    removed = actions.add_parser(
        "close-removed",
        help="Close an AVIT whose repository was deleted (verified first; no report is attached)",
    )
    removed.add_argument("number", metavar="AVIT")
    removed.add_argument("--yes", action="store_true", help="Apply without prompting")
    sn.add_avit_arguments(removed)
    resolve = actions.add_parser(
        "resolve",
        help="Upload the FP report to the AVIT; close it and tune Semgrep when it is a false positive",
    )
    resolve.add_argument("number", metavar="AVIT")
    resolve.add_argument(
        "--report",
        required=True,
        help="FP review report (Markdown) naming the AVIT in Original finding",
    )
    resolve.add_argument(
        "--pdf",
        "--docx",
        dest="document",
        required=True,
        help="PDF report to attach (a Word report from an earlier run is also accepted)",
    )
    resolve.add_argument(
        "--attachment-name",
        help="Filename for the new AVIT report that replaces any previous Threatlint report",
    )
    resolve.add_argument(
        "--unless-newer-report",
        action="store_true",
        help="Change nothing if the AVIT already has a newer Threatlint report than --attachment-name (for retrying a write-back).",
    )
    resolve.add_argument(
        "--semgrep-deployment", help="Semgrep deployment slug when the token can access several"
    )
    resolve.add_argument(
        "--semgrep-rule-hash-id", help="Authoritative ruleHashId for Secrets-product correlation"
    )
    resolve.add_argument(
        "--skip-semgrep", action="store_true", help="Do not change Semgrep triage or rules"
    )
    resolve.add_argument(
        "--skip-rule-tuning",
        action="store_true",
        help="Ignore the Semgrep finding but do not replace the rule",
    )
    resolve.add_argument(
        "--tuning-reason",
        default="",
        help="Why tuning was skipped; logged with the AVIT for Semgrep triage and repair later",
    )
    resolve.add_argument(
        "--checkout",
        help="The AVIT checkout (from `avit checkout`); used to validate the tuned rule, then deleted",
    )
    resolve.add_argument(
        "--keep-checkout", action="store_true", help="Do not delete the checkout after resolving"
    )
    resolve.add_argument(
        "--yes",
        action="store_true",
        help="Apply without prompting (the caller has confirmed the verdict)",
    )
    sn.add_avit_arguments(resolve)
    fix = actions.add_parser(
        "fix-pr",
        help="Open an Azure DevOps or GitHub pull request for a reviewed AVIT fix and request review from the code's recent authors",
    )
    fix.add_argument("number", metavar="AVIT")
    fix.add_argument(
        "--report", required=True, help="Reviewed Markdown report containing a Proposed fix patch"
    )
    fix.add_argument(
        "--checkout",
        required=True,
        help="Clean checkout of the exact reviewed repository and branch",
    )
    fix.add_argument(
        "--target", required=True, help="JSON repository target emitted by avit checkout"
    )
    fix.add_argument("--yes", action="store_true", help="Create the PR without prompting")
    sn.add_avit_arguments(fix)
    prepare = actions.add_parser(
        "prepare-fix",
        help="Inspect local evidence and proposed-fix readiness without tracker or repository writes",
    )
    prepare.add_argument("number", metavar="AVIT")
    prepare.add_argument("--report", required=True, help="Reviewed Markdown report to assess")
    prepare.add_argument(
        "--checkout",
        required=True,
        help="Clean checkout of the exact reviewed repository and branch",
    )
    prepare.add_argument(
        "--target", required=True, help="JSON repository target emitted by avit checkout"
    )
    prepare.add_argument(
        "--aws-profile",
        help="Accepted for workflow compatibility; evidence preparation uses no AWS credentials",
    )
    backlog = actions.add_parser(
        "tuning-backlog",
        help="List Semgrep tuning, triage, and scanner follow-ups logged for repair later",
    )
    backlog.add_argument("--json", action="store_true", help="Print one JSON object per follow-up")
    tuning = actions.add_parser(
        "prepare-tuning", help="Check a proposed Semgrep tuning before AVIT write-back"
    )
    tuning.add_argument("number", metavar="AVIT")
    tuning.add_argument("--report", required=True, help="Reviewed Markdown report to assess")
    tuning.add_argument("--checkout", required=True, help="Repository checkout used for the review")
    tuning.add_argument(
        "--target", required=True, help="JSON repository target emitted by avit checkout"
    )
    tuning.add_argument("--rule-base", help="Project rule source saved by semgrep rule-base")
    tuning.add_argument("--aws-profile", help="AWS profile for reading the Semgrep credential")
    from threatlint.dast import add_dast_parser

    add_dast_parser(actions)


def session(args):
    if not args.snow_instance:
        raise ResolveError(f"Set the ServiceNow instance with --snow-instance or {sn.INSTANCE_ENV}")
    instance = sn.validate_instance_url(args.snow_instance)
    client_id, client_secret = sn.resolve_credentials(args.aws_profile)
    return instance, sn.access_token(instance, client_id, client_secret)


def confirm(question: str, yes: bool) -> None:
    if yes:
        return
    if not sys.stdin.isatty():
        raise ResolveError("Confirmation required: rerun with --yes after reviewing the verdict")
    if input(f"{question} [y/N] ").strip().lower() not in ("y", "yes"):
        raise ResolveError("Cancelled; nothing was changed")


def _proposal_inputs(args):
    [avit] = sn.parse_avit_numbers(args.number)
    try:
        if (
            Path(args.target).stat().st_size > 64 * 1024
            or Path(args.report).stat().st_size > 2 * 1024 * 1024
        ):
            raise ResolveError("The reviewed report or repository target exceeds its size limit")
        target = json.loads(Path(args.target).read_text(encoding="utf-8"))
    except (ValueError, OSError):
        raise ResolveError("The reviewed repository target could not be read") from None
    if not isinstance(target, dict) or target.get("avit", avit) != avit:
        raise ResolveError("The repository target does not belong to this AVIT")
    report = Path(args.report).read_text(encoding="utf-8")
    return avit, report, target


def cmd_prepare_fix(args) -> int:
    from threatlint.avit_evidence import assess_review  # noqa: PLC0415

    avit, report, target = _proposal_inputs(args)
    print(json.dumps(assess_review(avit, report, args.checkout, target)))
    return 0


def cmd_prepare_tuning(args) -> int:
    from threatlint.avit_tuning import assess_draft  # noqa: PLC0415

    avit, report, target = _proposal_inputs(args)
    print(json.dumps(assess_draft(avit, report, target, args)))
    return 0


def cmd_fix_pr(args) -> int:
    from threatlint.avit_pr import create_fix_pr  # noqa: PLC0415

    avit, report, target = _proposal_inputs(args)
    confirm(
        f"{avit}: open a pull request with its proposed fix and notify its reviewers?", args.yes
    )
    result = create_fix_pr(
        avit, report, args.checkout, target, profile=args.aws_profile, instance=args.snow_instance
    )
    print(json.dumps(result))
    return 0


# `avit resolve` exits 6 when ServiceNow did not complete the write-back (docs/ci-templates.md#exit-codes), so a
# caller can resolve again with the same report once the cause is fixed, without reviewing the AVIT again.
WRITE_BACK_INCOMPLETE = 6


def run(handler, args, *, remove_checkout) -> int:
    from threatlint.avit_report import ClosedAvitSemgrepError, RuleNotTuned  # noqa: PLC0415
    from threatlint.avit_semgrep import TriageScopeBlocked  # noqa: PLC0415

    try:
        return handler(args)
    except ClosedAvitSemgrepError as exc:
        # The AVIT is closed with its report; the Semgrep step is logged for repair later and does not fail the run.
        print(f"  ! Semgrep follow-up needed (logged for repair later): {exc}")
        return 5
    except RuleNotTuned as exc:
        if exc.triage_reason:
            print(f"  ! {exc.triage_reason}")
        print(f"  ! Rule not tuned: {exc}")
        # Exit 4: the Workbench reads it as rule-not-tuned (docs/ci-templates.md#exit-codes).
        return 4
    except TriageScopeBlocked as exc:
        # Workbench distinguishes a confirmed pre-write scope block from an uncertain write.
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 3
    except (ResolveError, sn.ServiceNowError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return WRITE_BACK_INCOMPLETE if getattr(exc, "write_back_incomplete", False) else 1
    finally:
        if (
            getattr(args, "avit_command", "") in ("resolve", "semgrep")
            and not getattr(args, "keep_checkout", False)
            and remove_checkout(getattr(args, "checkout", None))
        ):
            print(f"  ✓ Deleted the local checkout {args.checkout}")
