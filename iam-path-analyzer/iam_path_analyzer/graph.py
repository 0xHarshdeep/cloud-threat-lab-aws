"""Load an IAM authorization export into derived permission maps.

The export is the JSON from `aws iam get-account-authorization-details`.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path


def action_matches(pattern: str, action: str) -> bool:
    """Case-insensitive IAM action match with * and ? wildcards."""
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def statement_allows(statement: dict, action: str) -> tuple[bool, bool]:
    """Return (allowed, conditioned) for an Allow statement matching action."""
    if statement.get("Effect") != "Allow":
        return False, False
    actions = statement.get("Action") or []
    if isinstance(actions, str):
        actions = [actions]
    matched = any(action_matches(a, action) for a in actions)
    return matched, bool(statement.get("Condition"))


@dataclass
class Principal:
    name: str
    kind: str  # user | role | group
    arn: str
    policies: list[dict] = field(default_factory=list)
    boundary: str | None = None
    groups: list[str] = field(default_factory=list)
    trust: dict | None = None

    def allows(self, action: str) -> tuple[bool, bool]:
        """Effective allow across attached policies; conditioned if any match is conditional."""
        allowed = False
        conditioned = False
        for policy in self.policies:
            for statement in policy.get("Statement", []):
                ok, cond = statement_allows(statement, action)
                if ok:
                    allowed = True
                    conditioned = conditioned or cond
        return allowed, conditioned


@dataclass
class Account:
    account_id: str
    principals: dict[str, Principal]
    managed_policies: dict[str, dict]  # policy name -> document

    def by_kind(self, kind: str) -> list[Principal]:
        return [p for p in self.principals.values() if p.kind == kind]

    def is_admin(self, principal: Principal) -> bool:
        allowed, _ = principal.allows("*:*")
        if allowed:
            return True
        # AdministratorAccess managed policy name may be attached even if the export
        # includes it by ARN in Policies (policy document present in RolePolicyList).
        for policy in principal.policies:
            if policy.get("_name") == "AdministratorAccess":
                return True
        return False


def _doc_from_policy(policy: dict) -> dict:
    doc = policy.get("PolicyDocument") or policy.get("document") or {}
    doc = dict(doc)
    doc["_name"] = policy.get("PolicyName") or policy.get("name") or ""
    return doc


def _inline_docs(entries: list[dict]) -> list[dict]:
    out = []
    for entry in entries or []:
        doc = entry.get("PolicyDocument") or entry.get("policyDocument") or {}
        doc = dict(doc)
        doc["_name"] = entry.get("PolicyName") or entry.get("policyName") or "inline"
        out.append(doc)
    return out


def load_account(path: str | Path) -> Account:
    data = json.loads(Path(path).read_text(encoding="utf-8"))

    # Managed policy docs may be in Policies, or referenced by ARN from
    # UserPolicyList/AttachedManagedPolicies.
    managed: dict[str, dict] = {}
    for policy in data.get("Policies", []):
        name = policy.get("PolicyName", "")
        managed[name] = _doc_from_policy(policy)
    # Common admin managed policy may be attached but not listed in Policies.
    managed.setdefault("AdministratorAccess", {"_name": "AdministratorAccess", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})

    principals: dict[str, Principal] = {}

    for user in data.get("UserDetailList", []):
        name = user.get("UserName", "")
        arn = user.get("Arn", f"arn:aws:iam::{data.get('account_id', '')}:user/{name}")
        policies = list(_inline_docs(user.get("UserPolicyList", [])))
        for attached in user.get("AttachedManagedPolicies", []):
            policies.append({"PolicyName": attached.get("PolicyName"), "_name": attached.get("PolicyName"), "Statement": _infer_managed(attached, managed).get("Statement", [])})
        for group in user.get("GroupList", []):
            principals.setdefault(group, Principal(name=group, kind="group", arn=f"group/{group}"))
            principals[group].groups.append(name)
        principals[name] = Principal(
            name=name,
            kind="user",
            arn=arn,
            policies=policies,
            boundary=_boundary_arn(user),
            groups=list(user.get("GroupList", [])),
        )

    for role in data.get("RoleDetailList", []):
        name = role.get("RoleName", "")
        arn = role.get("Arn", f"arn:aws:iam::{data.get('account_id', '')}:role/{name}")
        policies = list(_inline_docs(role.get("RolePolicyList", [])))
        for attached in role.get("AttachedManagedPolicies", []):
            policies.append({"PolicyName": attached.get("PolicyName"), "_name": attached.get("PolicyName"), "Statement": _infer_managed(attached, managed).get("Statement", [])})
        principals[name] = Principal(
            name=name,
            kind="role",
            arn=arn,
            policies=policies,
            boundary=_boundary_arn(role),
            trust=role.get("AssumeRolePolicyDocument"),
        )

    for group in data.get("GroupDetailList", []):
        name = group.get("GroupName", "")
        if name not in principals:
            principals[name] = Principal(name=name, kind="group", arn=group.get("Arn", f"group/{name}"))
        g = principals[name]
        g.policies.extend(_inline_docs(group.get("GroupPolicyList", [])))
        for attached in group.get("AttachedManagedPolicies", []):
            g.policies.append({"PolicyName": attached.get("PolicyName"), "_name": attached.get("PolicyName"), "Statement": _infer_managed(attached, managed).get("Statement", [])})

    account_id = data.get("account_id") or _account_id_from_arn(next(iter(principals.values())).arn if principals else "")
    account = Account(account_id=account_id, principals=principals, managed_policies=managed)
    # Fold user group policies into user effective policies.
    for principal in principals.values():
        if principal.kind == "user":
            for group_name in principal.groups:
                gp = principals.get(group_name)
                if gp is not None:
                    principal.policies.extend(gp.policies)
    return account


def _infer_managed(attached: dict, managed: dict) -> dict:
    name = attached.get("PolicyName")
    if name and name in managed:
        return managed[name]
    # An attached policy that is not in the Policies list: assume it grants nothing
    # unless it is the well-known AdministratorAccess name.
    if name == "AdministratorAccess" or (attached.get("PolicyArn") or "").endswith("/AdministratorAccess"):
        return {"_name": "AdministratorAccess", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    return {"_name": name or "", "Statement": []}


def _boundary_arn(principal: dict) -> str | None:
    boundary = principal.get("PermissionsBoundary")
    if isinstance(boundary, dict):
        return boundary.get("PermissionsBoundaryArn") or boundary.get("PermissionsBoundaryType")
    return boundary


def _account_id_from_arn(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""
