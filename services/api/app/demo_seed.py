"""National demo seed path (SIH build brief section 51 / 35).

Loads the repository's own `samples/national_demo` fixture -- nothing else -- as a
new scan under a project explicitly labelled CONTROLLED DEMO DATA, so a judge demo
is reliable and reproducible without requiring the operator to have their own
enterprise codebase on hand. This must never be confused with, or silently upgraded
into, a way to seed arbitrary/real data: the source directory is hard-coded to the
repository fixture.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from . import jobs, persistence
from .models import BusinessContext

DEMO_PROJECT_NAME = "CipherSetu National Demo (CONTROLLED DEMO DATA)"

def _resolve_repo_root() -> Path:
    """Resolve a repository/runtime root that actually contains the demo fixture.

    Local source checkout: <repo>/services/api/app/demo_seed.py -> <repo>/samples.
    Docker image:          /app/app/demo_seed.py             -> /app/samples.

    CIPHERSETU_REPO_ROOT may be used by an operator to override both.  We search
    parents rather than indexing a fixed depth so importing this module cannot crash
    in a shallower container filesystem.
    """
    override = os.environ.get("CIPHERSETU_REPO_ROOT")
    if override:
        return Path(override).expanduser().resolve()

    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "samples" / "national_demo").is_dir():
            return parent
    # Return the application workdir as a stable fallback; seed_national_demo()
    # will raise DemoFixtureMissing with the concrete path instead of failing import.
    return here.parent.parent


_REPO_ROOT = _resolve_repo_root()
_DEMO_FIXTURE_DIR = _REPO_ROOT / "samples" / "national_demo"


class DemoFixtureMissing(RuntimeError):
    pass


def _find_or_create_demo_project() -> str:
    session = persistence.get_session()
    try:
        existing = (
            session.query(persistence.Project)
            .filter_by(name=DEMO_PROJECT_NAME)
            .order_by(persistence.Project.created_at.asc())
            .first()
        )
        if existing is not None:
            return existing.id
    finally:
        session.close()
    project = jobs.create_project(DEMO_PROJECT_NAME)
    return project.id


def seed_national_demo() -> dict[str, str]:
    if not _DEMO_FIXTURE_DIR.is_dir():
        raise DemoFixtureMissing(
            f"samples/national_demo not found at {_DEMO_FIXTURE_DIR} -- the demo fixture "
            "must ship inside the repository; nothing is generated on the fly."
        )

    project_id = _find_or_create_demo_project()

    # submit_scan_job deletes root_dir after the job finishes, so copy the fixture
    # into a throwaway temp directory rather than scanning (and losing) the
    # repository's own copy.
    work_root = Path(tempfile.mkdtemp(prefix="ciphersetu-demo-"))
    fixture_copy = work_root / "national_demo"
    shutil.copytree(_DEMO_FIXTURE_DIR, fixture_copy)

    # Representative, explicitly-labelled business context for the demo corpus --
    # not inferred from the fixture's source code, consistent with section 7 of the
    # build brief ("business context is supplied by operator/enterprise metadata").
    demo_context = BusinessContext(
        data_sensitivity="high",
        data_lifetime_years=10,
        business_criticality="critical",
        migration_time_years=3,
        internet_exposed=True,
        compliance_required=True,
    )

    scan_id = jobs.submit_scan_job(
        project_id,
        fixture_copy,
        demo_context,
        quantum_horizon_years=10,
        input_type="controlled-demo-fixture",
        cleanup_root_after=True,
    )
    return {"project_id": project_id, "scan_id": scan_id, "label": DEMO_PROJECT_NAME}
