"""Administrator API for the settings that can be changed in the product.

``GET /api/v1/settings`` lists every editable setting with its current value and where the value
comes from. ``POST /api/v1/settings/{key}`` saves a new value and ``POST /api/v1/settings/{key}/reset``
takes the saved change away again. Every route needs the admin permission; a change also needs the
same-origin check and ``confirmed: true``, which the page sends after the person confirms.

A secret is never accepted or returned: a credential setting holds only the NAME of the variable
that holds it, and the answer says whether that variable is set. The rules, ranges and the layer
the values are kept in are in ``maverick.editable_settings``.
"""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator
from starlette.concurrency import run_in_threadpool

from .auth import caller_principal, require_global_permission, require_permission

router = APIRouter(prefix="/api/v1")
_WARNING_ROUTE = "/settings/agent_keys.expiry_warning_days"
_PRIVATE = {"Cache-Control": "private, no-store"}


class ChangeIn(BaseModel):
    """The new value, and that the person confirmed it. Nothing else is accepted."""

    model_config = ConfigDict(extra="forbid")

    value: Any
    confirmed: Literal[True]


class ResetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmed: Literal[True]


class WarningReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: StrictInt = Field(ge=0, le=365)


class WarningApplyIn(WarningReviewIn):
    review_revision: str = Field(strict=True, min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    confirmed: Literal[True]

    @field_validator("confirmed", mode="before")
    @classmethod
    def exact_confirmation(cls, value: object) -> object:
        if value is not True:
            raise ValueError("Explicit confirmation is required.")
        return value


def _same_origin(request: Request) -> None:
    from .app import _require_same_origin

    _require_same_origin(request)


async def _run(work):
    """Run one settings call off the event loop, turning its refusals into plain answers."""
    from maverick.audit.errors import AuditRefused
    from maverick.editable_settings import SettingRefused

    try:
        return await run_in_threadpool(work)
    except SettingRefused as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    except AuditRefused as exc:
        raise HTTPException(
            status_code=503,
            detail="This could not be written to the audit log, so nothing was changed. Try again; if it keeps "
                   "failing, check where the audit log is stored.") from exc


def _actor(request: Request) -> str:
    return caller_principal(request) or "operator"


def _warning_authority(request: Request) -> tuple[str, str | None]:
    from maverick.client import ClientBindingError
    from maverick.config import config_source_errors, load_config, single_read
    from maverick.paths import TenantPolicyError, current_tenant_id_strict

    from ._request_memo import fresh_configuration
    from .app import require_page_visible
    from .auth import auth_genuinely_off, require_global_permission
    from .ui_visibility import VisibilityStoreError, display_visibility_reads

    try:
        with fresh_configuration(), single_read(fresh=True):
            require_permission(request, "admin")
            require_global_permission(request, "admin")
            _same_origin(request)
            workspace = current_tenant_id_strict()
            with display_visibility_reads(strict=True):
                require_page_visible(request, "/settings")
            load_config()
            if config_source_errors():
                raise HTTPException(503, "Current settings could not be checked. Try again.")
            actor = caller_principal(request) or ("local:dashboard" if auth_genuinely_off() else "static-dashboard-operator")
            return actor, workspace
    except (ClientBindingError, TenantPolicyError, VisibilityStoreError) as exc:
        raise HTTPException(503, "Current Settings access could not be checked. Try again.") from exc


async def _warning_call(request: Request, response: Response, work, *, applying: bool = False) -> dict:
    from maverick.audit.errors import AuditRefused
    from maverick.editable_settings import SettingRefused

    def authority():
        return _warning_authority(request)

    unavailable = ("The warning days may have changed. Check the current setting and Audit trail before reviewing again."
                   if applying else "The warning days could not be reviewed. Try again.")

    def perform():
        # Fail before touching the settings lock for callers without access;
        # core calls the same authority check again after acquiring that lock.
        authority()
        return work(authority=authority)

    try:
        outcome = await run_in_threadpool(perform)
    except HTTPException as exc:
        exc.headers = {**(exc.headers or {}), **_PRIVATE}
        raise
    except SettingRefused as exc:
        raise HTTPException(exc.status, str(exc) if exc.status != 503 else unavailable, headers=_PRIVATE) from exc
    except AuditRefused as exc:
        raise HTTPException(503, unavailable, headers=_PRIVATE) from exc
    response.headers.update(_PRIVATE)
    return outcome


@router.post(f"{_WARNING_ROUTE}/review")
async def review_warning_days(request: Request, response: Response, body: WarningReviewIn) -> dict:
    from maverick import editable_settings

    return await _warning_call(request, response, lambda authority: editable_settings.review_warning_days(body.value, authority=authority))


@router.post(f"{_WARNING_ROUTE}/apply")
async def apply_warning_days(request: Request, response: Response, body: WarningApplyIn) -> dict:
    from maverick import editable_settings

    from . import step_up

    def _work(authority):
        step_up.require_recent_mfa(request, "change_auth_settings")
        return editable_settings.apply_warning_days(body.value, body.review_revision, authority=authority)

    return await _warning_call(
        request, response,
        _work,
        applying=True,
    )


@router.get("/settings")
async def list_settings(request: Request) -> dict:
    """Every section and setting with its value and source (admin)."""
    require_permission(request, "admin")
    require_global_permission(request, "admin")
    from maverick import editable_settings

    return await _run(editable_settings.describe)


@router.post("/settings/{key}")
async def change_setting(request: Request, key: str, body: ChangeIn) -> dict:
    """Save a new value for one setting (admin)."""
    require_permission(request, "admin")
    require_global_permission(request, "admin")
    _same_origin(request)
    from . import step_up

    step_up.require_recent_mfa(request, "change_auth_settings")
    from maverick import editable_settings

    return await _run(lambda: editable_settings.change(key, body.value, actor=_actor(request)))


@router.post("/settings/{key}/reset")
async def reset_setting(request: Request, key: str, body: ResetIn) -> dict:
    """Take a saved change away, so the deployment's value applies again (admin)."""
    require_permission(request, "admin")
    require_global_permission(request, "admin")
    _same_origin(request)
    from . import step_up

    step_up.require_recent_mfa(request, "change_auth_settings")
    from maverick import editable_settings

    return await _run(lambda: editable_settings.reset(key, actor=_actor(request)))


class PlatformChangeIn(BaseModel):
    """Only the supported switches and credential variable names for one card."""

    model_config = ConfigDict(extra="forbid")

    confirmed: Literal[True]
    enabled: StrictBool | None = None
    use_managed_identity: StrictBool | None = None
    allow_switch_off: StrictBool | None = None
    credentials: dict[str, str] = Field(default_factory=dict, max_length=3)


@router.post("/settings/platform-checks/{platform}")
async def change_platform(request: Request, platform: str, body: PlatformChangeIn) -> dict:
    require_permission(request, "admin")
    require_global_permission(request, "admin")
    _same_origin(request)
    from . import step_up

    step_up.require_recent_mfa(request, "change_auth_settings")
    from maverick import editable_settings

    changes = body.model_dump(exclude_none=True, exclude={"confirmed"})
    await _run(lambda: editable_settings.change_platform(platform, changes, actor=_actor(request)))
    from .platform_settings import cards

    return await _run(lambda: cards(only=platform)[0])
