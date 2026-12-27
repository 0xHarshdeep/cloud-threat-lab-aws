"""Privilege-escalation primitives and the escalation hops they produce.

Model: an actor principal can take a hop to another principal it can "become"
(target user/role) or to a synthetic ``<actor> (self-admin)`` terminal when the
primitive grants admin to the actor directly.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from .graph import Account, Principal


@dataclass
class Hop:
    primitive: str
    title: str
    permission: str
    target: str
    conditioned: bool
    evidence: list[str]
    remediation: str


@dataclass
class Primitive:
    id: str
    title: str
    permission: str
    secondary_permission: str | None
    target: str
    result: str
    weight: int
    mitigation: str


def load_primitives(path: str | Path | None = None) -> list[Primitive]:
    path = Path(path) if path else Path(__file__).resolve().parents[1] / "rules" / "primitives.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [
        Primitive(
            id=item["id"],
            title=item["title"],
            permission=item["permission"],
            secondary_permission=item.get("secondary_permission"),
            target=item["target"],
            result=item["result"],
            weight=int(item.get("weight", 1)),
            mitigation=item.get("mitigation", ""),
        )
        for item in data["primitives"]
    ]


def self_admin_name(principal: Principal) -> str:
    return f"{principal.name} (self-admin)"


def _statement_matches(action: str, statement: dict) -> bool:
    if statement.get("Effect") != "Allow":
        return False
    actions = statement.get("Action") or []
    if isinstance(actions, str):
        actions = [actions]
    return any(fnmatchcase(action.lower(), a.lower()) for a in actions)


def _evidence_for(principal: Principal, action: str) -> list[str]:
    out = []
    for policy in principal.policies:
        for statement in policy.get("Statement", []):
            if _statement_matches(action, statement):
                name = policy.get("_name") or "inline"
                sid = statement.get("Sid")
                out.append(f"policy: {name}" + (f" ({sid})" if sid else ""))
    return out


def _trusts_service(trust: dict | None, service: str) -> bool:
    for statement in (trust or {}).get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal") or {}
        if isinstance(principal, str) and principal in ("*", service):
            return True
        services = principal.get("Service") or []
        if isinstance(services, str):
            services = [services]
        if service in services:
            return True
    return False


def trusted_by(account: Account, principal: Principal, role: Principal) -> tuple[bool, bool]:
    """Whether role's trust allows principal to call sts:AssumeRole; (allowed, conditioned)."""
    if role.trust is None:
        return False, False
    for statement in role.trust.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue
        principals = statement.get("Principal") or {}
        allowed = False
        if isinstance(principals, str):
            allowed = principals == "*"
        else:
            aws = principals.get("AWS")
            if isinstance(aws, str):
                aws = [aws]
            for entry in aws or []:
                if entry in ("*", f"arn:aws:iam::{account.account_id}:root"):
                    allowed = True
                elif entry == principal.arn or entry.endswith("/" + principal.name):
                    allowed = True
        if allowed:
            return True, bool(statement.get("Condition"))
    return False, False


def escalation_hops(account: Account) -> dict[str, list[Hop]]:
    """Map every non-admin principal name to the escalation hops it can take."""
    prims = {p.id: p for p in load_primitives()}
    users = [p for p in account.by_kind("user") if not account.is_admin(p)]
    roles = account.by_kind("role")
    admin_groups = [g for g in account.by_kind("group") if account.is_admin(g)]
    hops: dict[str, list[Hop]] = {}

    for actor in account.principals.values():
        if actor.kind == "group" or account.is_admin(actor):
            continue
        out: list[Hop] = []

        def allow(action: str) -> tuple[bool, bool]:
            return actor.allows(action)

        def add(prim_id: str, target: str, conditioned: bool) -> None:
            prim = prims[prim_id]
            out.append(
                Hop(
                    primitive=prim.id,
                    title=prim.title,
                    permission=prim.permission if not prim.secondary_permission else f"{prim.permission} + {prim.secondary_permission}",
                    target=target,
                    conditioned=conditioned,
                    evidence=_evidence_for(actor, prim.permission),
                    remediation=prim.mitigation,
                )
            )

        # P1/P2/P3: act on another user and take over their identity.
        for prim_id, perm in (("P1", "iam:CreateAccessKey"), ("P2", "iam:CreateLoginProfile"), ("P3", "iam:UpdateLoginProfile")):
            ok, cond = allow(perm)
            if ok:
                for user in users:
                    if user.name != actor.name:
                        add(prim_id, user.name, cond)

        # P4/P7: inline or managed admin policy on self.
        for prim_id, perm in (("P4", "iam:PutUserPolicy"), ("P7", "iam:AttachUserPolicy")):
            ok, cond = allow(perm)
            if ok and actor.kind == "user":
                add(prim_id, self_admin_name(actor), cond)

        # P5/P8: policy on a group the actor belongs to.
        for prim_id, perm in (("P5", "iam:PutGroupPolicy"), ("P8", "iam:AttachGroupPolicy")):
            ok, cond = allow(perm)
            if ok and actor.kind == "user" and actor.groups:
                add(prim_id, self_admin_name(actor), cond)

        # P10: join a privileged group.
        ok, cond = allow("iam:AddUserToGroup")
        if ok and actor.kind == "user" and admin_groups:
            add("P10", self_admin_name(actor), cond)

        # P11/P12: rewrite a managed policy the actor uses.
        for prim_id, perm in (("P11", "iam:CreatePolicyVersion"), ("P12", "iam:SetDefaultPolicyVersion")):
            ok, cond = allow(perm)
            if ok and actor.policies:
                add(prim_id, self_admin_name(actor), cond)

        # P6/P9: policy on a role the actor can already assume.
        assume_ok, assume_cond = allow("sts:AssumeRole")
        for prim_id, perm in (("P6", "iam:PutRolePolicy"), ("P9", "iam:AttachRolePolicy")):
            ok, cond = allow(perm)
            if ok and assume_ok:
                for role in roles:
                    if role.name == actor.name:
                        continue
                    trusted, trust_cond = trusted_by(account, actor, role)
                    if trusted:
                        add(prim_id, role.name, cond or assume_cond or trust_cond)

        # P13: change a role's trust policy, then assume it.
        ok, cond = allow("iam:UpdateAssumeRolePolicy")
        if ok and assume_ok:
            for role in roles:
                if role.name != actor.name:
                    add("P13", role.name, cond or assume_cond)

        # P14-P17: PassRole + service action on a role that trusts that service.
        pass_ok, pass_cond = allow("iam:PassRole")
        if pass_ok:
            service_map = {
                "P14": ("lambda:CreateFunction", "lambda.amazonaws.com"),
                "P15": ("ec2:RunInstances", "ec2.amazonaws.com"),
                "P16": ("cloudformation:CreateStack", "cloudformation.amazonaws.com"),
                "P17": ("datapipeline:CreatePipeline", "datapipeline.amazonaws.com"),
            }
            for prim_id, (sec_perm, service) in service_map.items():
                sec_ok, sec_cond = allow(sec_perm)
                if not sec_ok:
                    continue
                for role in roles:
                    if role.name != actor.name and _trusts_service(role.trust, service):
                        add(prim_id, role.name, pass_cond or sec_cond)

        # P18: replace code of a Lambda function (role trusted by Lambda).
        ok, cond = allow("lambda:UpdateFunctionCode")
        if ok:
            for role in roles:
                if role.name != actor.name and _trusts_service(role.trust, "lambda.amazonaws.com"):
                    add("P18", role.name, cond)

        # P19: assume a role trusted for the actor.
        if assume_ok:
            for role in roles:
                if role.name == actor.name:
                    continue
                trusted, trust_cond = trusted_by(account, actor, role)
                if trusted:
                    add("P19", role.name, assume_cond or trust_cond)

        # P20: remove the actor's own permissions boundary.
        if actor.boundary:
            perm = "iam:DeleteUserPermissionsBoundary" if actor.kind == "user" else "iam:DeleteRolePermissionsBoundary"
            ok, cond = allow(perm)
            if ok and actor.policies:
                add("P20", self_admin_name(actor), cond)

        hops[actor.name] = out
    return hops
