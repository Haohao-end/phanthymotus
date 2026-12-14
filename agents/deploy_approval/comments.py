"""Status comment rendering for a deployment (stateless GitHub persistence).

One lifecycle comment per PR. Uses a hidden marker for idempotent PATCH.
Each action-required state shows: status, bound head, who acts next, exact commands.
No obsolete lifecycle states, no build_index, no dpl_x.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import re
import html
import json
import time
from zoneinfo import ZoneInfo

import urllib.parse
from .models import BuildInfo
from .image_ref import validate_image_ref

BOT_MARKER = "<!-- deploy-approval-agent -->"
_BEIJING = ZoneInfo("Asia/Shanghai")

# One user-visible action section title for every lifecycle state.
NEXT_ACTION_TITLE = "现在需要做什么"
_MACHINE_SELECTOR_NOTE = "请直接执行上方对应机器的那条命令，不要自行改写命令中的机器。"

# Upload identities that authenticate a file but are not the developer's GitHub
# account. They are never rendered as "@uploader" in an upload notification.
_NON_ACCOUNT_UPLOADERS = frozenset({
    "shared-link", "evidence-capability", "4pd-pr-assistant[bot]",
    "anonymous", "unknown", "unverified", "guest",
})

_MAX_VISIBLE_LIFECYCLE_BYTES = 48 * 1024  # 48 KiB soft budget


def beijing_now_str() -> str:
    now = _dt.datetime.now(_BEIJING)
    return now.strftime("%Y-%m-%d %H:%M:%S")


def lifecycle_marker(repo: str, pr_number: int) -> str:
    return f"<!-- deploy-approval-lifecycle:{repo}:{pr_number} -->"


def _short(sha: str) -> str:
    return (sha or "")[:7]


def _short_digest(image_ref: str) -> str:
    """Return a compact display for an image ref: short digest or truncated tag."""
    if "@sha256:" in (image_ref or ""):
        digest = image_ref.split("@sha256:", 1)[1].strip()
        if len(digest) < 12:
            return ""
        return f"@sha256:{digest[:12]}"
    # Tag form — show the tag portion (after last :)
    if image_ref and ":" in image_ref:
        tag = image_ref.rsplit(":", 1)[-1]
        if len(tag) > 40:
            return tag[:40] + "\u2026"
        return tag
    return ""


def _runtime_checked_at_beijing(value):
    """Render a runtime check timestamp as Beijing wall time, best-effort."""
    if not value:
        return ""
    try:
        parsed = _dt.datetime.fromisoformat(
            str(value).replace("Z", "+00:00"),
        )
    except (TypeError, ValueError):
        return ""
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return ""
    return parsed.astimezone(_BEIJING).strftime("%Y-%m-%d %H:%M:%S")


def _compact_image_ref(image_ref: str) -> str:
    """Display an image_ref: full tag for tag form, short digest for legacy digest form."""
    if "@sha256:" in (image_ref or ""):
        digest = image_ref.split("@sha256:", 1)[1].strip()
        if len(digest) < 12:
            return ""
        return f"@sha256:{digest[:12]}"
    # Tag form — show the FULL image_ref (safe, no credentials)
    return image_ref if image_ref else ""


def _escape(text: str) -> str:
    """Escape untrusted text for Markdown cells, inline code and HTML."""
    value = str(text if text is not None else "")
    value = html.escape(value, quote=True).replace("\r", " ").replace("\n", " ")
    for char in "`|[]*_~\\":
        value = value.replace(char, f"&#{ord(char)};")
    return value


def _safe_display_text(value) -> str:
    text = str(value if value is not None else "")
    try:
        from .evidence_builder import _redact_secrets

        text = _redact_secrets(text)
    except ImportError:
        pass
    text = re.sub(
        r"(?i)\b(?:[\w.-]*token|[\w.-]*password|[\w.-]*secret|capability|authorization)\b\s*[:=]\s*[^\s,;&]+",
        "[凭据已隐藏]", text,
    )
    text = re.sub(
        r"(?i)\b(?:token|password|secret|capability)\s+[A-Za-z0-9._~+/=-]{8,}",
        "[凭据已隐藏]", text,
    )
    text = re.sub(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", "Bearer [凭据已隐藏]", text,
    )
    text = re.sub(
        r"(?i)(https?://)[^/@\s]+:[^/@\s]+@", r"\1[凭据已隐藏]@", text,
    )
    return text


def _lifecycle_body(lines: list[str]) -> str:
    # The service owns the visible event block; this sentinel does not create a
    # second visible-history block when that writer preserves existing events.
    return "\n".join([*lines, "<!-- deploy-approval-history -->"])


_DEPLOYMENT_PHASE_LABELS = {
    "deployed": "已部署",
    "deploying": "部署中",
    "executing": "部署中",
    "preflight": "准备中",
    "pending": "等待中",
    "failed": "部署失败",
    "cancelled": "已取消",
    "uncertain": "结果待确认",
}


def _deployment_table(deployments=None, components=None, machine_groups=None) -> str:
    snapshots = {c.get("component_id"): c for c in components or [] if isinstance(c, dict)}
    lines = ["| 机器 | IP | 组件 | 变体/路径 | 镜像 | 结果 |",
             "|---|---|---|---|---|---|"]
    count = 0
    for dep in deployments or []:
        if not isinstance(dep, dict):
            continue
        local = dict(snapshots)
        snapshot = dep.get("components", dep.get("component_snapshot", []))
        if isinstance(snapshot, dict):
            snapshot = ([snapshot] if "component_id" in snapshot else
                        [dict(c, component_id=k) for k, c in snapshot.items() if isinstance(c, dict)])
        snapshot_ids = []
        for c in snapshot or []:
            if isinstance(c, dict):
                local[c.get("component_id")] = c
                if c.get("component_id"):
                    snapshot_ids.append(c["component_id"])
        machine = dep.get("machine") or dep.get("alias") or "机器未提供"
        ip = dep.get("ip") or "实际部署 IP 未记录"
        phase = dep.get("phase") or dep.get("result") or dep.get("status") or ""
        result = _DEPLOYMENT_PHASE_LABELS.get(
            str(phase).strip().casefold(), "状态未确认",
        )
        if dep.get("historical_identity_unconfirmed") is True:
            result += " · 历史地址未记录，需要重新确认设备身份"
        elif not dep.get("feishu_number") or not dep.get("identity_binding"):
            result += " · 部署时未保存飞书身份，需要重新确认设备身份"
        if dep.get("error"):
            result += "：" + _safe_display_text(dep["error"])
        if dep.get("updated_at") or dep.get("timestamp"):
            result += " · " + str(dep.get("updated_at") or dep.get("timestamp"))
        ids = dep.get("component_ids") or ([dep["component_id"]] if dep.get("component_id") else snapshot_ids or ["组件未提供"])
        for cid in ids:
            c = local.get(cid, dep if dep.get("component_id") == cid else {})
            values = tuple(_safe_display_text(value) for value in (
                machine, ip, c.get("target") or cid,
                c.get("variant") or c.get("driver_path") or "—",
                c.get("image_ref") or dep.get("image_ref") or "—", result,
            ))
            lines.append("| " + " | ".join(_escape(v) for v in values) + " |")
            count += 1
    if count:
        return "\n".join(lines)
    return ("部署信息暂时不可用。" if deployments else "还没有发起部署。")


_RUNTIME_CHECKS_START = "<!-- deploy-approval-runtime-action:start -->"
_RUNTIME_CHECKS_END = "<!-- deploy-approval-runtime-action:end -->"
_LEGACY_RUNTIME_CHECKS_START = "<!-- deploy-approval-runtime-checks:start -->"
_LEGACY_RUNTIME_CHECKS_END = "<!-- deploy-approval-runtime-checks:end -->"


def _runtime_component_label(component: dict) -> str:
    target = str(
        component.get("target") or component.get("component_target")
        or component.get("name") or component.get("label") or ""
    ).strip()
    variant = str(component.get("variant", "") or "").strip()
    if target.casefold() == "core":
        return f"Agent Core {variant}".strip()
    if target.casefold() == "driver":
        path = str(component.get("driver_path") or variant or "").strip()
        return f"driver {path}" if path else "driver"
    return f"{target} {variant}" if variant else target

def _agent_core_is_available(*records) -> bool:
    """Require explicit health when no verified endpoint has been supplied."""
    available_statuses = {"available", "healthy", "reachable", "ok"}
    statuses = [
        str(record.get("agent_core_status") or "").strip().casefold().replace("_", "-")
        for record in records if isinstance(record, dict)
        and record.get("agent_core_status")
    ]
    flags = [
        record.get("agent_core_available", record.get("agent_core_reachable"))
        for record in records if isinstance(record, dict)
        and ("agent_core_available" in record or "agent_core_reachable" in record)
    ]
    if statuses and not all(status in available_statuses for status in statuses):
        return False
    if flags and not all(value is True for value in flags):
        return False
    return bool(statuses or flags)

def _verified_endpoints_for_machine(machine: dict) -> list[dict]:
    """Read only Service's live verified_endpoints; never infer a selector.

    A nonempty endpoint row is itself the Service's authenticated Core proof.
    Explicit credential or connectivity failures still fail closed. An unknown
    Core with no verified row is unavailable.
    """
    if (not isinstance(machine, dict)
            or machine.get("repo_authorized") is not True
            or machine.get("identity_confirmed") is not True):
        return []

    def explicitly_unavailable(record):
        if not isinstance(record, dict):
            return False
        status = str(record.get("agent_core_status") or "").strip().casefold().replace("-", "_")
        if status in {"credential_missing", "credentials_missing", "missing_credentials",
                      "unavailable", "offline", "unreachable"}:
            return True
        for field in ("agent_core_available", "agent_core_reachable"):
            if field in record and record[field] is not True:
                return True
        return False

    if explicitly_unavailable(machine):
        return []
    rows = machine.get("verified_endpoints")
    if not isinstance(rows, list):
        return []
    if machine.get("approval_available") is not True:
        reasons = {
            str(reason or "").strip().upper()
            for reason in machine.get("blocking_reasons", [])
        } if isinstance(machine.get("blocking_reasons"), (list, tuple, set)) else set()
        endpoint_override_reasons = {
            "AGENT_CORE_UNKNOWN", "AGENT_CORE_UNAVAILABLE",
        }
        if (not reasons or not reasons.issubset(endpoint_override_reasons)
                or not rows):
            return []
    result = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or explicitly_unavailable(row):
            continue
        raw_ip = row.get("ip")
        try:
            ip = str(ipaddress.IPv4Address(raw_ip.strip())) if isinstance(raw_ip, str) else ""
        except ValueError:
            ip = ""
        component_ids = row.get("component_ids")
        ids = {
            value for value in component_ids
            if isinstance(value, str) and value
        } if isinstance(component_ids, list) else set()
        if not ip or ip in seen or not ids:
            continue
        seen.add(ip)
        result.append({
            "ip": ip,
            "label": str(row.get("label") or "").strip(),
            "component_ids": ids,
        })
    return result

def _physical_machine_key(machine: dict) -> str:
    for field in ("node_id", "machine_id", "machine_identity", "device_id"):
        value = machine.get(field) if isinstance(machine, dict) else None
        if isinstance(value, str) and value.strip():
            return field + ":" + value.strip().casefold()
    alias = _machine_alias(machine) if isinstance(machine, dict) else ""
    if alias and machine.get("identity_confirmed") is True:
        return "alias:" + alias.casefold()
    return ""


def _connection_failure_label(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    folded = text.casefold()
    if any(token in folded for token in ("401", "403", "auth", "credential", "token", "unauthorized")):
        return "Agent Core 鉴权失败"
    if any(token in folded for token in ("timeout", "timed out", "超时", "deadline")):
        return "Agent Core 连接超时"
    if any(token in folded for token in ("unreachable", "offline", "refused", "connect", "不可达", "离线")):
        return "Agent Core 当前不可达"
    return ""

_MACHINE_BLOCK_REASON_TEXT = {
    "AGENT_CORE_CREDENTIAL_MISSING": "Agent Core 凭证未配置",
    "AGENT_CORE_AUTH_FAILED": "Agent Core 鉴权失败",
    "AGENT_CORE_NETWORK_FAILED": "Agent Core 网络连接失败",
    "AGENT_CORE_UNAVAILABLE": "Agent Core 当前不可达",
    "AGENT_CORE_UNKNOWN": "Agent Core 验证未取得确定结果",
    "MACHINE_NOT_AUTHORIZED": "当前仓库没有授权这台机器",
    "REPOSITORY_POLICY_MISSING": "当前仓库机器策略不可用",
    "MACHINE_NOT_BOUND": "设备尚未绑定到当前仓库机器策略",
    "FEISHU_DEVICE_NOT_FOUND": "飞书快照中不存在已绑定的设备编号",
    "FEISHU_SNAPSHOT_UNAVAILABLE": "当前飞书设备快照无法确认",
    "IP_CONFLICT": "当前飞书设备 IP 存在冲突",
    "MACHINE_CONFIGURATION_CHANGED": "机器配置在验证期间发生变化",
    "MACHINE_IDENTITY_MISMATCH": "机器身份与当前仓库策略不匹配",
    "OWNER_NOT_CONFIGURED": "机器负责人尚未配置",
    "COMPONENT_INCOMPATIBLE": "机器上的 Agent Core 未确认本次组件运行实例",
    "TARGET_UNSUPPORTED": "机器不支持本次部署目标",
    "PLATFORM_MISMATCH": "机器平台与构建结果不兼容",
    "PLATFORM_UNVERIFIED": "机器平台尚未确认",
    "VARIANT_MISMATCH": "机器型号与构建变体不兼容",
    "DRIVER_PATH_MISMATCH": "Driver 路径与机器登记信息不匹配",
    "PRIMARY_IP_AMBIGUOUS": "机器登记 IP 存在冲突",
}

def _machine_unavailability_notes(machine: dict) -> list[str]:
    """Describe Service-reported failures without using them as selectors."""
    if (not isinstance(machine, dict)
            or machine.get("repository_scope_authorized") is not True):
        return []
    requested_component_ids = machine.get("requested_component_ids")
    if not isinstance(requested_component_ids, (list, tuple, set)):
        return []
    requested_component_ids = {
        value for value in requested_component_ids
        if isinstance(value, str) and value
    }
    if not requested_component_ids:
        return []
    notes = []
    status = str(machine.get("agent_core_status") or "").strip().casefold().replace("-", "_")
    request_attempted = machine.get("agent_core_request_attempted") is True
    has_verified_endpoint = bool(
        isinstance(machine.get("verified_endpoints"), list)
        and machine.get("verified_endpoints")
    )
    verified_component_ids = set()
    verified_endpoints = machine.get("verified_endpoints")
    if isinstance(verified_endpoints, list):
        for endpoint in verified_endpoints:
            if not isinstance(endpoint, dict):
                continue
            component_ids = endpoint.get("component_ids")
            if isinstance(component_ids, (list, tuple, set)):
                verified_component_ids.update(
                    value for value in component_ids
                    if isinstance(value, str) and value in requested_component_ids
                )
    all_requested_components_verified = requested_component_ids.issubset(
        verified_component_ids,
    )
    endpoint_rows = []
    for field in (
        "endpoint_diagnostics", "endpoint_checks", "endpoint_failures",
        "unavailable_endpoints", "failed_endpoints",
    ):
        rows = machine.get(field)
        if isinstance(rows, list):
            endpoint_rows.extend(row for row in rows if isinstance(row, dict))
    has_scoped_request_diagnostic = False
    endpoint_notes = []
    for endpoint in endpoint_rows:
        component_id = endpoint.get("component_id")
        if isinstance(component_id, str) and component_id not in requested_component_ids:
            continue
        component_ids = endpoint.get("component_ids")
        if isinstance(component_ids, (list, tuple, set)):
            component_ids = {
                value for value in component_ids
                if isinstance(value, str) and value
            }
            if not requested_component_ids.intersection(component_ids):
                continue
        state = str(
            endpoint.get("agent_core_status") or endpoint.get("status")
            or endpoint.get("state") or ""
        ).strip().casefold().replace("-", "_")
        if endpoint.get("request_attempted") is not True:
            if state == "not_checked":
                preflight_reason = str(endpoint.get("reason") or "").strip()
                preflight_label = {
                    "Agent Core 凭证未配置，未发起请求。": (
                        "Agent Core 凭证尚未配置，连接检查没有发起。"
                    ),
                    "当前仓库策略无法读取，未发起 Agent Core 请求。": (
                        "当前仓库机器策略暂时无法读取，连接检查没有发起。"
                    ),
                }.get(preflight_reason)
                if preflight_label:
                    endpoint_notes.append(preflight_label)
            continue
        has_scoped_request_diagnostic = True
        if all_requested_components_verified:
            continue
        if isinstance(component_id, str) and component_id in verified_component_ids:
            continue
        if isinstance(component_ids, (list, tuple, set)):
            scoped_component_ids = {
                value for value in component_ids
                if isinstance(value, str) and value in requested_component_ids
            }
            if scoped_component_ids and scoped_component_ids.issubset(
                    verified_component_ids):
                continue
        reachable = endpoint.get("reachable", endpoint.get("agent_core_available"))
        if state == "runtime_incompatible":
            if not isinstance(component_id, str):
                continue
            endpoint_notes.append(
                "Agent Core 已连接，但未找到本次部署所需的组件运行实例。"
            )
            continue
        if reachable is True or state in {
                "available", "healthy", "reachable", "ok", "match", "incompatible"}:
            continue
        detail = endpoint.get("reason") or endpoint.get("error")
        explicit_http_auth_failure = bool(re.search(
            r"(?:unexpected status|http(?: status)?|status(?: code)?)\s*[:=]?\s*(401|403)\b",
            str(detail), re.IGNORECASE,
        ))
        if state == "credential_missing":
            label = "Agent Core 凭证未配置"
        elif state == "authentication_failed" or explicit_http_auth_failure:
            label = "Agent Core 鉴权失败"
        elif state == "network_failed":
            label = "Agent Core 网络连接失败"
        else:
            label = _connection_failure_label(detail)
        if label:
            endpoint_notes.append(label)
        elif state in {"unavailable", "offline", "unreachable"}:
            endpoint_notes.append("Agent Core 当前不可达")
        elif state == "unknown":
            endpoint_notes.append("Agent Core 验证未取得确定结果")
    report_agent_core_failure = (
        request_attempted and not has_verified_endpoint
        and (not endpoint_rows or has_scoped_request_diagnostic)
    )
    notes.extend(endpoint_notes)
    if report_agent_core_failure and not endpoint_notes:
        status_note = {
            "credential_missing": "Agent Core 凭证未配置",
            "authentication_failed": "Agent Core 鉴权失败",
            "network_failed": "Agent Core 网络连接失败",
            "unavailable": "Agent Core 当前不可达",
            "offline": "Agent Core 当前不可达",
            "unreachable": "Agent Core 当前不可达",
            "unknown": "Agent Core 验证未取得确定结果",
        }.get(status)
        if status_note:
            notes.append(status_note)
    reasons = machine.get("blocking_reasons")
    if isinstance(reasons, (list, tuple, set)):
        for reason in reasons:
            reason_key = str(reason or "").strip().upper()
            if (reason_key.startswith("AGENT_CORE_")
                    and (not report_agent_core_failure or endpoint_notes)):
                continue
            if (reason_key == "AGENT_CORE_CREDENTIAL_MISSING"
                    and status != "credential_missing"):
                continue
            if reason_key == "AGENT_CORE_UNAVAILABLE" and status != "unavailable":
                continue
            if reason_key == "AGENT_CORE_UNKNOWN" and status != "unknown":
                continue
            label = _MACHINE_BLOCK_REASON_TEXT.get(reason_key)
            if label:
                notes.append(label)
    if report_agent_core_failure:
        for field in ("agent_core_error", "connection_error", "unavailable_reason"):
            detail = machine.get(field)
            explicit_http_auth_failure = bool(re.search(
                r"(?:unexpected status|http(?: status)?|status(?: code)?)\s*[:=]?\s*(401|403)\b",
                str(detail or ""), re.IGNORECASE,
            ))
            label = (
                "Agent Core 凭证未配置" if status == "credential_missing" else
                "Agent Core 鉴权失败"
                if status == "authentication_failed" or explicit_http_auth_failure else
                "Agent Core 网络连接失败" if status == "network_failed" else
                _connection_failure_label(detail)
            )
            if label:
                notes.append(label)
    return list(dict.fromkeys(notes))

def _verified_approval_rows(machine_groups, component_ids) -> list[dict]:
    requested_ids = {
        value for value in component_ids
        if isinstance(value, str) and value
    } if isinstance(component_ids, (list, tuple, set)) else set()
    if not requested_ids:
        return []
    rows = []
    for group in machine_groups if isinstance(machine_groups, list) else []:
        if not isinstance(group, dict):
            continue
        alias = _machine_alias(group) or "机器"
        physical_id = _physical_machine_key(group)
        for endpoint in _verified_endpoints_for_machine(group):
            compatible_ids = requested_ids.intersection(endpoint["component_ids"])
            if compatible_ids:
                rows.append({
                    "alias": alias,
                    "physical_id": physical_id,
                    "ip": endpoint["ip"],
                    "label": endpoint["label"],
                    "owners": _owner_names({}, {}, group),
                    "component_ids": compatible_ids,
                })
    ip_owners = {}
    for row in rows:
        ip_owners.setdefault(row["ip"], set()).add(
            row["physical_id"] or row["alias"].casefold(),
        )
    return [
        row for row in rows if len(ip_owners.get(row["ip"], set())) == 1
    ]

def _static_display_eligible(machine) -> bool:
    """Static display eligibility: repository authorization + unique binding.

    Approval commands remain gated on the live ``repo_authorized`` /
    ``identity_confirmed`` / verified endpoints. The blocking-machine display
    must survive a Feishu outage, so it uses the static authorization plus a
    unique binding instead of the real-time identity result.
    """
    if not isinstance(machine, dict):
        return False
    if "static_eligible" in machine:
        return machine.get("static_eligible") is True
    # New Service groups carry the static authorization explicitly; a
    # display-only group (already identity-verified read-only projection) may
    # still expose ``repo_authorized`` only.
    if (machine.get("repository_scope_authorized") is not True
            and machine.get("repo_authorized") is not True):
        return False
    reasons = {
        str(value or "").strip().upper()
        for value in machine.get("blocking_reasons", [])
        if isinstance(value, str)
    } if isinstance(machine.get("blocking_reasons"), (list, tuple, set)) else set()
    return not reasons.intersection({
        "MACHINE_NOT_BOUND", "IP_CONFLICT", "MACHINE_NOT_AUTHORIZED",
        "REPOSITORY_POLICY_MISSING", "OWNER_NOT_CONFIGURED",
    })

def _approval_display_scope(machine) -> bool:
    """Repository static authorization for machines that must stay visible.

    ``_static_display_eligible`` additionally requires a unique binding, so an
    IP conflict fails that gate even though the machine remains repository
    authorized. Such a machine still owns a compatible component and must be
    shown with its real blocker and no command, never silently dropped.
    """
    if not isinstance(machine, dict):
        return False
    return machine.get("repository_scope_authorized") is True


def _unavailability_render(machine_groups, *, suppressed_aliases=None):
    """Render blocking reasons once and report the machines actually shown.

    Returns ``(lines, rendered_aliases)``. ``rendered_aliases`` is the
    casefolded set of aliases whose lines were appended, so callers decide
    "already explained" from real output rather than from the mere presence
    of a diagnosed reason. ``suppressed_aliases`` are machines that already
    received an approval command: their reasons would duplicate the command
    block, so they are skipped here.
    """
    suppressed = {
        alias.casefold() for alias in suppressed_aliases or ()
        if isinstance(alias, str) and alias
    }
    seen = set()
    lines = []
    for group in machine_groups if isinstance(machine_groups, (list, tuple)) else []:
        if not isinstance(group, dict):
            continue
        reasons = _machine_unavailability_notes(group)
        alias = _machine_alias(group)
        if not alias or not reasons:
            continue
        folded_alias = alias.casefold()
        if folded_alias in suppressed or folded_alias in seen:
            continue
        seen.add(folded_alias)
        owner_text = _owner_label(_display_values(group.get("owners")),
                                  mention=False)
        for reason in reasons:
            lines.append(
                f"- `{_escape(alias)}`（负责人：{owner_text}）："
                f"{_escape(reason)}"
            )
    return lines, seen


def _unavailability_lines(machine_groups) -> list[str]:
    # Each machine keeps its own reasons and its own owner set; owners are
    # never merged across machines. Only machines carrying the current
    # component scope are enumerated.
    return _unavailability_render(machine_groups)[0]

def runtime_image_checks_block(
    runtime_checks, components, *, lifecycle_status: str = "",
    machine_groups=None, machine_inventory=None, machine_diagnostics=None,
    machine_context=None, test_only: bool | None = None,
    existing_commands: set[str] | None = None,
    approval_machine_scope: str | None = None,
    pending_component_ids: set[str] | None = None,
) -> str:
    """Render verified runtime findings as Next action text, never a new section."""
    if not isinstance(runtime_checks, list) or not runtime_checks:
        return ""
    component_map = {
        item.get("component_id"): item for item in components or []
        if isinstance(item, dict) and isinstance(item.get("component_id"), str)
    }
    groups = _record_rows(machine_groups)
    diagnostics = _machine_diagnostic_rows(machine_diagnostics)
    group_by_alias = {_machine_alias(row).casefold(): row for row in groups
                      if _machine_alias(row)}
    endpoint_aliases: dict[str, set[str]] = {}
    for group in groups:
        alias = _machine_alias(group)
        if not alias:
            continue
        for endpoint in _verified_endpoints_for_machine(group):
            endpoint_aliases.setdefault(endpoint["ip"], set()).add(alias)
    diagnostic_by_alias = {_machine_alias(row).casefold(): row for row in diagnostics
                           if _machine_alias(row)}

    def runtime_failure_reason(check, group, diagnostic):
        sources = [source for source in (group, diagnostic) if isinstance(source, dict)]
        diagnostics_for_check = [
            item for source in sources
            for item in source.get("endpoint_diagnostics", [])
            if isinstance(item, dict)
            and (not item.get("ip") or item.get("ip") == check.get("ip"))
            and (not item.get("component_id")
                 or item.get("component_id") == check.get("component_id"))
        ]
        statuses = {
            str(item.get("status", "")).casefold()
            for item in diagnostics_for_check
        }
        agent_statuses = {
            str(source.get("agent_core_status", "")).casefold()
            for source in sources
        }
        reasons = {
            str(value).upper() for source in sources
            for value in source.get("blocking_reasons", [])
            if isinstance(value, str)
        }
        if "credential_missing" in statuses or "credential_missing" in agent_statuses:
            return "Agent Core 凭证未配置"
        if "authentication_failed" in statuses or "authentication_failed" in agent_statuses:
            return "Agent Core 鉴权失败"
        if "network_failed" in statuses or "unavailable" in statuses \
                or "network_failed" in agent_statuses:
            return "Agent Core 网络连接失败或当前不可达"
        if "runtime_incompatible" in statuses or "COMPONENT_INCOMPATIBLE" in reasons:
            return "Agent Core 已连接，但无法确认本次组件的运行状态"
        for reason in (
            "MACHINE_NOT_AUTHORIZED", "MACHINE_NOT_BOUND",
            "FEISHU_DEVICE_NOT_FOUND", "FEISHU_SNAPSHOT_UNAVAILABLE",
            "IP_CONFLICT", "MACHINE_IDENTITY_MISMATCH",
            "REPOSITORY_POLICY_MISSING", "OWNER_NOT_CONFIGURED",
            "PLATFORM_MISMATCH", "PLATFORM_UNVERIFIED", "VARIANT_MISMATCH",
            "TARGET_UNSUPPORTED", "COMPONENT_INCOMPATIBLE",
        ):
            if reason in reasons:
                return _MACHINE_BLOCK_REASON_TEXT.get(reason, "当前机器条件未通过")
        for item in diagnostics_for_check:
            text = _connection_failure_label(item.get("reason", ""))
            if text:
                return text
        return "Agent Core 当前无法读取组件运行状态"

    def verified_selectors_for(check, group, component_id):
        if (isinstance(approval_machine_scope, str)
                and str(check.get("machine", "") or "").strip()
                != approval_machine_scope.strip()):
            return []
        if (not isinstance(group, dict)
                or group.get("approval_available") is not True
                or group.get("identity_confirmed") is not True
                or group.get("repo_authorized") is not True
                or not isinstance(component_id, str) or not component_id):
            return []
        historical_identity_unconfirmed = check.get("status") == "identity_changed"
        if (not historical_identity_unconfirmed and (
                _field_flag(check, "approval_available", "safe_to_approve", "safe_to_deploy") is False
                or _field_flag(check, "component_compatible", "components_compatible") is False)):
            return []
        selected = []
        for endpoint in _verified_endpoints_for_machine(group):
            if component_id in endpoint["component_ids"]:
                selected.append(endpoint["ip"])
        if not selected and (
                _field_flag(check, "approval_available", "safe_to_approve", "safe_to_deploy") is True
                and _field_flag(check, "component_compatible", "components_compatible") is True
                and _field_flag(check, "repository_authorized", "repo_authorized") is True
                and _field_flag(check, "identity_confirmed", "machine_identity_confirmed") is True):
            raw_selector = check.get("command_selector")
            try:
                selector = str(ipaddress.IPv4Address(raw_selector.strip())) \
                    if isinstance(raw_selector, str) else ""
            except ValueError:
                selector = ""
            if selector:
                selected.append(selector)
        if isinstance(approval_machine_scope, str):
            machine_alias = str(check.get("machine", "") or "").strip()
            selected = [
                ip for ip in selected
                if endpoint_aliases.get(ip) == {machine_alias}
            ]
        return sorted(set(selected))

    grouped: dict[str, dict] = {}
    seen_checks = set()
    for check in runtime_checks:
        if not isinstance(check, dict):
            continue
        machine = str(check.get("machine", "") or "").strip()
        if not machine:
            continue
        key = machine.casefold()
        group = group_by_alias.get(key, {})
        diagnostic = diagnostic_by_alias.get(key, {})
        identity_values = [value for value in (
            _field_flag(record, "identity_confirmed", "machine_identity_confirmed")
            for record in (check, diagnostic, group)
        ) if value is not None]
        identity_confirmed = (
            False if False in identity_values else
            True if True in identity_values else None
        )
        repo_authorization_values = [value for value in (
            _field_flag(record, "repository_authorized", "repo_authorized")
            for record in (check, diagnostic, group)
        ) if value is not None]
        repo_authorization = (
            False if False in repo_authorization_values else
            True if True in repo_authorization_values else None
        )
        component_id = check.get("component_id")
        verified_ips = [
            endpoint["ip"] for endpoint in _verified_endpoints_for_machine(group)
            if component_id in endpoint["component_ids"]
        ] if isinstance(component_id, str) else []
        command_selectors = verified_selectors_for(check, group, component_id)
        component = component_map.get(check.get("component_id"), {})
        component_label = (
            _runtime_component_label(component)
            or _runtime_component_label(check)
            or "组件名称暂不可用"
        )
        target_image, observed_image = _runtime_image_values(check, component)
        images_confirmed = target_image != "未取得" and observed_image != "未取得"
        status = str(check.get("status", "unavailable") or "unavailable").casefold()
        if status not in {"match", "mismatch", "not_running", "unavailable", "identity_changed"}:
            status = "unavailable"
        if not images_confirmed and status != "identity_changed":
            command_selectors = []
        if (status in {"match", "mismatch"}
                and (not images_confirmed or identity_confirmed is not True
                     or repo_authorization is not True)):
            status = "unavailable"
        check_key = (
            key, tuple(verified_ips), component_id, status, target_image,
            observed_image, check.get("checked_at", ""),
        )
        if check_key in seen_checks:
            continue
        seen_checks.add(check_key)
        item = {
            "component": component_label,
            "target": target_image,
            "observed": observed_image,
            "status": status,
            "selectors": command_selectors,
            "images_confirmed": images_confirmed,
            "identity_confirmed": identity_confirmed,
            "repo_authorization": repo_authorization,
            "verified_ips": verified_ips,
            "history_ip": (
                "" if check.get("identity_reason") == "deployment_ip_unrecorded"
                else check.get("deployment_ip", check.get("ip", ""))
            ),
            "identity_reason": check.get("identity_reason", ""),
            "unavailable_reason": (
                runtime_failure_reason(check, group, diagnostic)
                if status == "unavailable" else ""
            ),
            "checked_at": check.get("checked_at"),
        }
        owners = _owner_names({}, {}, group)
        machine_row = grouped.setdefault(key, {
            "alias": machine, "ips": set(), "checks": [], "owners": owners,
        })
        machine_row["ips"].update(item["verified_ips"])
        if not item["verified_ips"]:
            current_ips = group.get("verification_endpoints", []) \
                if isinstance(group, dict) else []
            machine_row["ips"].update(
                value for value in current_ips
                if isinstance(value, str) and re.fullmatch(
                    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
                    r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}", value,
                )
            )
        machine_row["checks"].append(item)

    if not grouped:
        return ""
    if lifecycle_status == "deploying":
        return ""

    existing_commands = existing_commands or set()
    lines = []
    emitted_commands = set()
    # Scope only the blocking/unavailability display (approval scope). The
    # per-machine image comparison below intentionally keeps every runtime
    # check, including drift records for already-deployed machines.
    scoped_alias = (
        approval_machine_scope.strip()
        if isinstance(approval_machine_scope, str) else None
    )
    if pending_component_ids is not None:
        scope_component_ids = {
            value for value in pending_component_ids
            if isinstance(value, str) and value
        }
    else:
        scope_component_ids = set(component_map)
    scope_groups = [
        group for group in groups
        if isinstance(group, dict)
        and _static_display_eligible(group)
        and scope_component_ids.intersection(group.get("compatible_component_ids") or [])
        and (scoped_alias is None or _machine_alias(group) == scoped_alias)
    ]
    for key in sorted(grouped):
        row = grouped[key]
        ips = row["ips"]
        ip_text = "、".join(sorted(ips)) if ips else "IP 未确认"
        owner_text = _owner_label(
            row["owners"], test_only=bool(test_only),
            mention=False,
        )
        lines.append(f"- {row['alias']}（{ip_text}） · 负责人：{owner_text}")
        selectors = set()
        for item in row["checks"]:
            component = _escape(item["component"])
            status = item["status"]
            if status == "match":
                if item["repo_authorization"] is not True:
                    message = "当前仓库尚未确认授权该机器，无法确认当前部署状态。"
                elif item["identity_confirmed"] is not True:
                    message = "机器身份未能确认，无法确认当前运行状态。"
                elif not item["images_confirmed"]:
                    message = "审批目标或当前运行镜像无法确认，不能判断是否一致；不生成审批命令。"
                else:
                    message = ""
                if message:
                    lines.append(f"  - {component}：{message}")
                    continue
                lines.extend([
                    f"  - {component}",
                    f"    审批目标：<code>{_escape(item['target'])}</code>",
                    f"    当前运行：<code>{_escape(item['observed'])}</code>",
                    "    运行镜像与本轮批准镜像一致。",
                ])
                checked = _runtime_checked_at_beijing(item.get("checked_at"))
                if checked:
                    lines.append(f"    最近检查：{checked}")
                if item["identity_reason"] == "historical_ip_reassigned":
                    lines.append(
                        f"    历史 IP <code>{_escape(item['history_ip'])}</code> 已关联其他飞书设备；未查询该历史地址。"
                    )
                continue
            if status == "mismatch":
                lines.extend([
                    f"  - {component}",
                    f"    审批目标：<code>{_escape(item['target'])}</code>",
                    f"    当前运行：<code>{_escape(item['observed'])}</code>",
                ])
                if not item["images_confirmed"]:
                    lines.append(
                        "    审批目标或当前运行镜像暂时无法确认，"
                        "需要等待自动检查完成后再判断。"
                    )
                else:
                    lines.append("    镜像不一致，需要重新部署。")
                checked = _runtime_checked_at_beijing(item.get("checked_at"))
                if checked:
                    lines.append(f"    最近检查：{checked}")
                if item["identity_reason"] == "historical_ip_reassigned":
                    lines.append(
                        f"    历史 IP <code>{_escape(item['history_ip'])}</code> 已关联其他飞书设备；未查询该历史地址。"
                    )
                if item["selectors"] and item["images_confirmed"]:
                    selectors.update(item["selectors"])
                elif item["images_confirmed"]:
                    reason = (
                        "当前仓库尚未确认授权该机器"
                        if item["repo_authorization"] is not True else
                        "机器身份暂时无法确认"
                        if item["identity_confirmed"] is not True else
                        "机器身份和仓库授权已经确认，但组件兼容性或审批条件还未确认"
                    )
                    lines.append(f"    {reason}，因此暂时不能生成重新部署命令。")
                continue
            if status == "identity_changed":
                identity_reasons = {
                    "identity_unrecorded": "历史部署没有保存飞书设备身份",
                    "deployment_ip_unrecorded": "历史部署没有保存实际 IP 和飞书设备身份",
                    "device_changed": "当前飞书设备编号与历史部署记录不同",
                    "snapshot_unavailable": "当前飞书快照无法确认设备身份",
                    "historical_ip_reassigned": "历史部署 IP 当前已关联其他飞书设备",
                    "address_changed": "历史部署地址已变化，需要在当前地址重新确认",
                }
                identity_reason = identity_reasons.get(
                    item["identity_reason"], "历史部署记录的设备身份或 IP 已无法确认",
                )
                lines.extend([
                    f"  - {component}：状态：UNAVAILABLE",
                    f"    审批目标：<code>{_escape(item['target'])}</code>",
                    f"    当前运行：<code>{_escape(item['observed'])}</code>",
                    f"    历史部署地址：<code>{_escape(item['history_ip'] or '未记录')}</code>；{identity_reason}。",
                    "    没有查询历史 IP；不要复用旧审批命令。",
                    "    需要按 PR Summary 中当前授权并验证过的地址重新确认。",
                ])
                checked = _runtime_checked_at_beijing(item.get("checked_at"))
                if checked:
                    lines.append(f"    最近检查：{checked}")
                for selector in item["selectors"]:
                    command = f"/approve_deploy machine={selector}"
                    if command not in existing_commands and command not in emitted_commands:
                        emitted_commands.add(command)
                        lines.extend([
                            "    可执行的重新确认命令：",
                            f"    `{command}`",
                        ])
            elif status == "not_running":
                lines.extend([
                    f"  - {component}：状态：UNAVAILABLE",
                    f"    审批目标：<code>{_escape(item['target'])}</code>",
                    f"    当前运行：<code>{_escape(item['observed'])}</code>",
                    "    组件当前未运行，暂时无法确认运行镜像；请等待自动检查重新确认。",
                ])
                checked = _runtime_checked_at_beijing(item.get("checked_at"))
                if checked:
                    lines.append(f"    最近检查：{checked}")
            else:
                lines.extend([
                    f"  - {component}：状态：UNAVAILABLE",
                    f"    审批目标：<code>{_escape(item['target'])}</code>",
                    f"    当前运行：<code>{_escape(item['observed'])}</code>",
                ])
                reason = item.get("unavailable_reason") or "Agent Core 当前无法读取组件运行状态"
                lines.append(f"    当前运行镜像无法确认：{_escape(reason)}；不能判断镜像是否一致。")
                checked = _runtime_checked_at_beijing(item.get("checked_at"))
                if checked:
                    lines.append(f"    最近检查：{checked}")
        for selector in sorted(selectors):
            command = f"/approve_deploy machine={selector}"
            if command in existing_commands:
                lines.append("    这台机器的重新部署命令已经在上方列出。")
                continue
            if command in emitted_commands:
                continue
            emitted_commands.add(command)
            # Service supplied this exact verified IPv4 endpoint.
            lines.extend([
                "  - 重新部署命令：",
                f"    `{command}`",
            ])
    lines.extend(_unavailability_lines(scope_groups))
    if not lines:
        return ""
    return "\n".join((_RUNTIME_CHECKS_START, *lines, _RUNTIME_CHECKS_END))

def _next_action_body_bounds(markdown: str) -> tuple[int, int] | None:
    """Return the exact body span of the one visible action guidance section.

    Newly rendered Summaries use the Chinese title. A Summary written before
    the rename still carries the legacy title, so both are accepted; two
    headings of either form fail closed instead of picking one arbitrarily.
    """
    headings = list(re.finditer(
        r"(?m)^### (?:Next action|" + re.escape(NEXT_ACTION_TITLE)
        + r")[ \t]*\r?$", markdown,
    ))
    if len(headings) != 1:
        return None
    heading = headings[0]
    newline_at = markdown.find("\n", heading.end())
    body_start = newline_at + 1 if newline_at >= 0 else heading.end()

    boundaries = []
    for marker in (
        "<!-- evidence-projection:start -->",
        "<!-- deploy-approval-visible-history:start -->",
    ):
        position = markdown.find(marker, body_start)
        if position >= 0:
            boundaries.append(position)

    fence_char = ""
    fence_length = 0
    offset = body_start
    for line in markdown[body_start:].splitlines(keepends=True):
        line_text = line.rstrip("\r\n")
        if fence_char:
            closing = re.match(r"^[ \t]{0,3}(`+|~+)[ \t]*$", line_text)
            if (closing is not None and closing.group(1)[0] == fence_char
                    and len(closing.group(1)) >= fence_length):
                fence_char = ""
                fence_length = 0
        else:
            fence = re.match(r"^[ \t]{0,3}(`{3,}|~{3,})", line_text)
            if fence is not None:
                fence_char = fence.group(1)[0]
                fence_length = len(fence.group(1))
            elif re.match(r"^[ \t]{0,3}###[ \t]+[^\r\n]*$", line_text):
                boundaries.append(offset)
                break
        offset += len(line)

    body_end = min(boundaries) if boundaries else len(markdown)
    return (body_start, body_end) if body_end >= body_start else None


def _extract_runtime_block(markdown: str) -> str:
    """Extract the runtime image-check block from anywhere in the markdown.

    Returns the content between marker tags (exclusive), or "" if no valid
    marker pair exists.
    """
    for start_marker, end_marker in (
        (_RUNTIME_CHECKS_START, _RUNTIME_CHECKS_END),
        (_LEGACY_RUNTIME_CHECKS_START, _LEGACY_RUNTIME_CHECKS_END),
    ):
        start = markdown.find(start_marker)
        if start < 0:
            continue
        end = markdown.find(end_marker, start + len(start_marker))
        if end < 0:
            continue
        return markdown[start + len(start_marker):end]
    return ""


def _runtime_marker_span(body: str) -> tuple[bool, tuple[int, int] | None]:
    """Validate a single current or legacy runtime marker pair in one body."""
    pairs = (
        (_RUNTIME_CHECKS_START, _RUNTIME_CHECKS_END),
        (_LEGACY_RUNTIME_CHECKS_START, _LEGACY_RUNTIME_CHECKS_END),
    )
    found = []
    for start_marker, end_marker in pairs:
        start_count = body.count(start_marker)
        end_count = body.count(end_marker)
        if start_count == 0 and end_count == 0:
            continue
        if start_count != 1 or end_count != 1:
            return False, None
        start = body.find(start_marker)
        end = body.find(end_marker, start + len(start_marker))
        if end < 0:
            return False, None
        found.append((start, end + len(end_marker)))
    if len(found) > 1:
        return False, None
    return True, found[0] if found else None


def _replace_runtime_next_action(markdown: str, runtime_action: str) -> str:
    bounds = _next_action_body_bounds(markdown)
    if bounds is None:
        return markdown
    body_start, body_end = bounds
    runtime_markers = (
        _RUNTIME_CHECKS_START, _RUNTIME_CHECKS_END,
        _LEGACY_RUNTIME_CHECKS_START, _LEGACY_RUNTIME_CHECKS_END,
    )
    outside = (markdown[:body_start], markdown[body_end:])
    if any(marker in part for marker in runtime_markers for part in outside):
        return markdown
    body = markdown[body_start:body_end]
    markers_valid, marker_span = _runtime_marker_span(body)
    if not markers_valid:
        return markdown
    if marker_span is None and not runtime_action:
        return markdown

    newline = "\r\n" if "\r\n" in markdown else "\n"
    separator = newline + newline
    if marker_span is not None:
        start, end = marker_span
        if runtime_action:
            updated_body = body[:start] + runtime_action + body[end:]
        else:
            # Remove the marker span plus the blank-line separator the
            # projection inserted. The trailing whitespace that used to follow
            # the Next action text is kept verbatim, so clearing the block
            # restores the original bytes inside the section.
            before_raw = body[:start]
            before = (
                before_raw[:-len(separator)]
                if before_raw.endswith(separator) else
                before_raw.rstrip("\r\n")
            )
            updated_body = before + body[end:]
    elif body.strip():
        # Keep the original trailing newlines after the runtime block so the
        # next section marker keeps its own line and removal stays reversible.
        text = body.rstrip("\r\n")
        trailing = body[len(text):]
        updated_body = text + separator + runtime_action + trailing
    else:
        # Whitespace-only body: keep that whitespace after the block so the
        # next section marker stays on its own line and removal stays exact.
        updated_body = newline + runtime_action + body

    return markdown[:body_start] + updated_body + markdown[body_end:]


def update_runtime_image_checks(
    markdown: str, runtime_checks, components, *, lifecycle_status: str = "",
    machine_groups=None, machine_inventory=None, machine_diagnostics=None,
    test_only: bool | None = None,
    approval_machine_scope: str | None = None,
    pending_component_ids: set[str] | None = None,
) -> str:
    """Update only the existing Next action while preserving other summary sections."""
    if not isinstance(markdown, str):
        return markdown
    bounds = _next_action_body_bounds(markdown)
    if bounds is None:
        return markdown
    body_start, body_end = bounds
    body = markdown[body_start:body_end]
    markers_valid, marker_span = _runtime_marker_span(body)
    if not markers_valid:
        return markdown

    body_without_runtime = (
        body if marker_span is None else
        body[:marker_span[0]] + body[marker_span[1]:]
    )
    context_markdown = (
        markdown[:body_start] + body_without_runtime + markdown[body_end:]
    )
    if test_only is None and "[test only]" in markdown.casefold():
        test_only = True
    machine_context = _lifecycle_machine_display_context(context_markdown)
    # The Summary renders commands through _escape(), so ``_`` appears as
    # ``&#95;``. Unescape before collecting commands, otherwise an existing
    # command is not recognised and gets emitted twice.
    existing_command_text = html.unescape(body_without_runtime)
    existing_commands = {
        f"/approve_deploy machine={match.group(1)}"
        for match in re.finditer(
            r"/approve_deploy[ \t]+machine=([A-Za-z0-9_.-]{1,128})",
            existing_command_text,
        )
    }
    if re.search(r"/approve_deploy(?![ \t]+machine=)", existing_command_text):
        existing_commands.add("/approve_deploy")
    block = runtime_image_checks_block(
        runtime_checks, components, lifecycle_status=lifecycle_status,
        machine_groups=machine_groups, machine_inventory=machine_inventory,
        machine_diagnostics=machine_diagnostics, machine_context=machine_context,
        test_only=test_only, existing_commands=existing_commands,
        approval_machine_scope=approval_machine_scope,
        pending_component_ids=pending_component_ids,
    )
    # An empty block is not a no-op: when the previous Summary still carries a
    # runtime marker interval, pass "" so _replace_runtime_next_action removes
    # that stale block instead of leaving it behind.
    return _replace_runtime_next_action(markdown, block)


def _build_table(builds: list[BuildInfo], components: list[dict] | None = None) -> str:
    """Render the build results table for deploy-ready comment."""
    image_refs = {
        (item.get("target", ""), item.get("driver_path", ""), item.get("variant", "")):
            item.get("image_ref", "")
        for item in components or [] if isinstance(item, dict)
    }
    lines = [
        "| 组件 | 版本 / 路径 | 镜像 | 构建 | 部署适配 |",
        "|---|---|---|---|---|",
    ]
    for b in builds:
        variant = _escape(b.variant or b.driver_path or chr(0x2014))
        image_ref = image_refs.get((b.target, b.driver_path, b.variant)) or b.image_tag
        build_status = "成功" if b.success else "失败"
        eligibility = "可部署" if b.success and b.deployable else "不支持"
        if not b.success:
            eligibility = "不可部署"
        lines.append(
            f"| {_escape(b.target)} | {variant} | `{_escape(image_ref)}` | "
            f"{build_status} | {eligibility} |"
        )
    return "\n".join(lines)


def _cos_evidence_block(
    object_key: str = "",
    sha256: str = "",
    size: int = 0,
    download_url: str = "",
) -> list[str]:
    """Keep signed COS bearer URLs out of GitHub Summary markdown."""
    return []


def _human_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    elif size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    else:
        return f"{size / (1024 * 1024):.1f} MB"


def evidence_upload_comment(
    repo: str, pr_number: int, head_sha: str, round_id: str,
    attachment_id: str, filename: str, *, download_url: str,
    preview_url: str = "", note: str = "", public_base_url: str = "",
    cos_url_validator=None, uploaded_by: str = "",
) -> str:
    """Build a safe notification for a ready media file.

    Text evidence remains in the trusted evidence record; public upload
    comments show only the media preview and its download link.

    Two link channels are accepted. The persistent Controller origin is the
    default. While only an ephemeral ingress exists, a caller may pass
    ``cos_url_validator``; each COS link is then accepted only if that
    server-supplied validator re-derives the object key, attachment identity
    and signature window for this exact attachment. Quick Tunnel hostnames are
    never accepted because the validator only recognizes the configured COS
    bucket host.
    """
    if (not _evidence_path(repo, pr_number)
            or not isinstance(head_sha, str)
            or re.fullmatch(r"[0-9a-f]{40}", head_sha) is None
            or not isinstance(round_id, str)
            or re.fullmatch(re.escape(head_sha) + r"-[0-9]+", round_id) is None
            or not isinstance(attachment_id, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", attachment_id) is None):
        return ""

    stable_base = _public_base(public_base_url)
    api_path = (_evidence_path(repo, pr_number) + "/attachments/"
                + urllib.parse.quote(attachment_id, safe=""))

    def trusted_access_url(value: str, action: str) -> str:
        if not stable_base or not isinstance(value, str) or len(value) > 4096:
            return ""
        try:
            parsed = urllib.parse.urlsplit(value)
            query = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
        except (TypeError, ValueError):
            return ""
        if (parsed.scheme != "https"
                or parsed.netloc != urllib.parse.urlsplit(stable_base).netloc
                or parsed.username or parsed.password or parsed.fragment
                or parsed.path != api_path + "/" + action
                or set(query) != {"cap"} or len(query["cap"]) != 1
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,2048}", query["cap"][0])):
            return ""
        return value

    def trusted_cos_url(value: str, action: str) -> str:
        if not callable(cos_url_validator) or not isinstance(value, str):
            return ""
        if not value or len(value) > 4096:
            return ""
        try:
            parsed = urllib.parse.urlsplit(value)
            if (parsed.scheme != "https" or parsed.username
                    or parsed.password or parsed.fragment):
                return ""
            if cos_url_validator(value, action) is not True:
                return ""
        except Exception:
            return ""
        return value

    stable_download = trusted_access_url(download_url, "download")
    stable_preview = trusted_access_url(preview_url, "preview")
    download_url = stable_download or trusted_cos_url(download_url, "download")
    preview_url = stable_preview or trusted_cos_url(preview_url, "preview")
    if not download_url:
        return ""
    clean_filename = filename if isinstance(filename, str) and filename.strip() else "测试证据"
    label = _escape(clean_filename.strip())
    suffix = clean_filename.rsplit(".", 1)[-1].lower() if "." in clean_filename else ""
    image_suffixes = {"png", "jpg", "jpeg", "gif", "webp"}
    video_suffixes = {"mp4", "webm"}
    if suffix not in image_suffixes | video_suffixes:
        return ""
    # The real GitHub account that uploaded the file. Internal upload
    # identities and malformed logins are never rendered as the developer, so
    # an unknown uploader degrades to an author-less sentence.
    uploader = ""
    if isinstance(uploaded_by, str):
        candidate = uploaded_by.strip().lstrip("@")
        if (candidate.casefold() not in _NON_ACCOUNT_UPLOADERS
                and re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}(?:\[bot\])?", candidate)):
            uploader = candidate
    author = f"开发者 @{uploader} " if uploader else "本轮"
    if suffix in image_suffixes:
        # The caption names the uploader and the exact file; the inline image is
        # a preview of this attachment and the link is the direct download.
        lines = [f"{author}已上传测试图片：{label}", ""]
        if preview_url:
            lines.extend([f"![{label}](<{preview_url}>)", ""])
        lines.append(f"[下载图片](<{download_url}>)")
    else:
        # Videos always link straight to the uploaded file for download.
        lines = [f"{author}已上传测试视频：{label}", "", f"[下载视频](<{download_url}>)"]
    notification_key = hashlib.sha256(
        f"{repo}:{pr_number}:{head_sha}:{round_id}:{attachment_id}".encode("utf-8")
    ).hexdigest()
    return "\n".join([
        BOT_MARKER,
        f"<!-- deploy-approval-evidence-upload:{notification_key} -->",
        *lines,
    ])


def stable_attachment_url(repo, pr_number, attachment_id, capability, *, action,
                          public_base_url="") -> str:
    """Build a stable Evidence route; the route signs private COS access on click."""
    base = _public_base(public_base_url)
    api = _evidence_path(repo, pr_number)
    if (not base or not api or action not in {"download", "preview"}
            or not isinstance(attachment_id, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", attachment_id) is None
            or not isinstance(capability, str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,2048}", capability)):
        return ""
    path = api + "/attachments/" + urllib.parse.quote(attachment_id, safe="") + "/" + action
    return base + path + "?" + urllib.parse.urlencode({"cap": capability})


# ── Workflow helper ──────────────────────────────────────────────


def _workflow_lines(
    status: str, evidence_complete: bool = False,
    deployments_complete: bool | None = None,
    record_test_complete: bool = False,
    failed_stage: str = "",
    direct_approved: bool = False,
    runtime_blocked: bool = False,
) -> str:
    """Return the fixed 8-step workflow as markdown.

    Always forward order. [x] for complete, [ ] for pending.
    First unchecked step marked with \u2190 **Next**.
    If all steps are checked, no Next marker is emitted.
    ``failed_stage`` decides how far a failed run may claim progress.
    When ``direct_approved`` is true the caller approved before sending a
    deployment request: step 3 renders "skipped (optional)" instead of a
    plain checkmark so the audit trail does not mislead readers.
    """
    step_defs = [
        ("1. Request Review", 0, "review"),
        ("2. Review Agent completed", 1, "reviewed"),
        ("3. Request deployment (optional)", 2, "request"),
        ("4. Machine approval(s)", 3, "approval"),
        ("5. All required components deployed", 4, "deployment"),
        ("6. Upload test video/images (optional)", 4, "evidence"),
        ("7. Record validation result", 5, "result"),
        ("8. Deployment accepted", 6, "accepted"),
    ]

    status_levels = {
        "review-required": 0,
        "reviewing": 1,
        "deploy-ready": 2,
        "deploy-requested": 3,
        "deploying": 4,
        "testing": 5,
        # Awaiting independent acceptance is still the testing step; only the
        # record-result step stays open.
        "acceptance-required": 5,
        "succeeded": 7,
    }
    # A failed run must never claim steps it cannot prove: ``failed`` marks the
    # first step that did not complete as Next and leaves everything after it
    # unchecked. An unknown stage falls back to the most conservative
    # progression — nothing is reported as completed.
    failed_first_pending = {
        "deployment": 4,
        "evidence": 5,
        "validation": 7,
        # Acceptance happens after the test result is recorded, so only the
        # final "Deployment accepted" step stays open.
        "acceptance": 7,
    }.get(failed_stage or "", 0)
    current_level = status_levels.get(status, 0)
    test_like = status in {"testing", "acceptance-required"}

    lines = []
    next_marked = False
    for index, (label, required_level, step) in enumerate(step_defs):
        if status == "failed":
            checked = index < failed_first_pending
        else:
            checked = current_level > required_level
            if step == "request" and current_level >= 2:
                # The request step is advisory; deploy-ready can proceed
                # directly to machine approval.
                checked = True
            if test_like and step == "deployment":
                # An unset flag means the caller did not assert incompleteness.
                checked = deployments_complete is not False
            if test_like and step == "evidence":
                checked = bool(evidence_complete)
            if test_like and step == "result":
                checked = bool(record_test_complete)
        mark = "[x]" if checked else "[ ]"
        line = f"- {mark} {label}"
        # While runtime checks block progress, neither step 7 (result) nor
        # step 8 (accepted) may advertise Next: the real next step is to
        # resolve the block, not to record a result or accept.
        if (status not in {"failed", "succeeded"}
                and not checked and not next_marked and step != "evidence"
                and not (runtime_blocked and step in {"result", "accepted"})):
            line += " \u2190 **Next**"
            next_marked = True
        elif (checked and direct_approved
              and label.startswith("3. ")
              and step == "request"):
            line += " · 已跳过（可选）"
        lines.append(line)

    return "\n".join(lines)

def _trusted_upload_page_url(value: str, repo: str, pr_number: int) -> str:
    """Accept only the configured HTTPS upload page for this exact PR."""
    if not isinstance(value, str) or len(value) > 4096:
        return ""
    try:
        parsed = urllib.parse.urlsplit(value)
        query = (urllib.parse.parse_qs(parsed.query, strict_parsing=True)
                 if parsed.query else {})
        from .config import is_evidence_ingress_url
        origin = f"{parsed.scheme}://{parsed.netloc}"
        expected_path = _evidence_path(repo, pr_number).replace(
            "/api/evidence/", "/evidence/", 1,
        )
    except (TypeError, UnicodeError, ValueError):
        return ""
    if (not expected_path or not is_evidence_ingress_url(origin)
            or parsed.path != expected_path or parsed.fragment
            or parsed.username or parsed.password):
        return ""
    if not query:
        return f"{origin}{expected_path}"
    if (set(query) != {"cap"} or len(query["cap"]) != 1
            or re.fullmatch(r"[A-Za-z0-9_.-]{1,2048}", query["cap"][0]) is None):
        return ""
    return value


def fixed_upload_page_url(
    repo: str, pr_number: int, public_base_url: str = "",
) -> str:
    """Return the permanent per-PR upload page from the supplied configured origin.

    The fixed page is public and carries no per-round capability. The origin is
    always supplied by the caller from the live Controller config; this module
    never loads configuration on its own, so every surface (Summary, status
    replies, notices) agrees on one origin. An invalid origin returns "".
    """
    if (not isinstance(repo, str) or not repo
            or type(pr_number) is not int or pr_number <= 0):
        return ""
    base = _public_base(public_base_url)
    if not base:
        return ""
    path = _evidence_path(repo, pr_number).replace(
        "/api/evidence/", "/evidence/", 1,
    )
    if not path.startswith("/evidence/"):
        return ""
    return _trusted_upload_page_url(base + path, repo, pr_number)


# Backwards-compatible alias; the origin is now always supplied by the caller.
def _configured_upload_page_url(
    repo: str, pr_number: int, public_base_url: str = "",
) -> str:
    return fixed_upload_page_url(repo, pr_number, public_base_url)


def _owner_mentions(owners, *, mention: bool = True) -> str:
    """Render actual machine-owner logins as one comma-separated label."""
    valid = []
    seen = set()
    for owner in owners or []:
        if not isinstance(owner, str):
            continue
        login = owner.strip().lstrip("@")
        if not login or _OWNER_LOGIN_RE.fullmatch(login) is None:
            continue
        if login.casefold().endswith("[bot]"):
            continue
        key = login.casefold()
        if key in seen:
            continue
        seen.add(key)
        valid.append(f"@{login}" if mention else login)
    return "、".join(valid)


def _upload_link_lines(upload_url: str) -> list[str]:
    """Render the fixed upload link block, if a validated URL is available."""
    if not upload_url:
        return []
    return [
        "",
        "上传测试视频或图片作为测试证据，供验收人判断实际开发效果（完全可选，不影响当前流程）：",
        f"[上传测试视频或图片](<{upload_url}>)",
    ]


def _testing_next_action(
    evidence_complete: bool, evidence_url: str = "", *,
    repo: str = "", pr_number: int = 0, upload_public_base_url: str = "",
    machine_owners=None, blocked_hint: str = "",
) -> str:
    """Testing guidance for one deployed round (upload is fully optional).

    The fixed upload link is derived only from the configured origin passed in
    by the caller; it never depends on a transient HTTPS probe result. Machine
    owners and the acceptance command are shown on clearly separated lines.
    When ``blocked_hint`` is set (runtime image drift or an unconfirmed device
    identity), that pending precondition replaces the acceptance command so an
    unmet condition never recommends ``/request_acceptance``.
    """
    upload_url = _trusted_upload_page_url(evidence_url, repo, pr_number)
    if not upload_url:
        upload_url = fixed_upload_page_url(repo, pr_number, upload_public_base_url)
    # While a runtime precondition blocks testing, never claim testing may
    # begin now; show the block instead.
    if blocked_hint:
        lines = ["机器已经部署，但测试开始前需要先完成以下确认。"]
        owner_text = _owner_mentions(machine_owners, mention=False)
        if owner_text:
            lines.append(f"本轮部署机器负责人：{owner_text}。")
        lines.extend(_upload_link_lines(upload_url))
        lines.extend(["", blocked_hint])
        return "\n".join(lines)
    lines = ["机器已经部署，现在可以开始测试。"]
    owner_text = _owner_mentions(machine_owners, mention=False)
    if owner_text:
        lines.append(f"本轮部署机器负责人：{owner_text}。")
    else:
        lines.append("测试完成后由本轮部署机器的负责人提交验收。")
    lines.append("请自行验证实际效果。")
    lines.extend(_upload_link_lines(upload_url))
    lines.extend(["", "测试完成后执行：", "`/request_acceptance`"])
    return "\n".join(lines)


def _acceptance_next_action(
    *, acceptance_reviewers=None, reviewers_configured: bool = True,
    upload_public_base_url: str = "", repo: str = "", pr_number: int = 0,
    evidence_url: str = "", blocked_hint: str = "",
    acceptance_pending: bool = True,
) -> list[str]:
    """Acceptance-required guidance with the reviewer and separate commands.

    A confirmed runtime image mismatch, an unreachable machine or an
    unconfirmed device identity always wins over the acceptance action: the
    block suppresses ``/record_test`` entirely so an unmet precondition never
    asks a reviewer to record a result. ``/record_test`` is only offered while
    this round actually has a pending acceptance request, because that is the
    only condition the command handler accepts.
    """
    upload_url = _trusted_upload_page_url(evidence_url, repo, pr_number)
    if not upload_url:
        upload_url = fixed_upload_page_url(repo, pr_number, upload_public_base_url)
    lines: list[str] = ["机器已经部署，本轮测试也已完成，现在等待验收。"]
    if blocked_hint:
        lines.extend(["", blocked_hint])
        reviewers = _owner_mentions(acceptance_reviewers, mention=False)
        if reviewers:
            lines.append(f"当前可验收账号：{reviewers}。")
        else:
            lines.append("当前没有授权验收账号。")
        lines.extend([
            "",
            "当前阻塞未解决前不能记录验收结果；请先解决上述镜像漂移、连接或身份阻塞，"
            "阻塞解决后才有授权验收账号可以检查测试证据和实际部署效果，再记录验收结果。",
        ])
        lines.extend(_upload_link_lines(upload_url))
        return lines
    reviewers = _owner_mentions(acceptance_reviewers, mention=False)
    if reviewers:
        lines.extend(["", f"当前可验收账号：{reviewers}。", "请由上述验收人检查测试证据和实际部署效果，然后记录结果："])
    elif not reviewers_configured:
        lines.extend([
            "",
            "当前仓库还没有可用的验收账号，暂时无法验收。请联系仓库维护者配置验收账号。",
        ])
    else:
        lines.extend([
            "",
            "当前没有可用的验收账号，暂时无法验收。请联系仓库维护者检查验收账号。",
        ])
    if reviewers and acceptance_pending:
        lines.extend(["", "`/record_test result=pass`", "`/record_test result=fail`"])
    elif not acceptance_pending:
        lines.extend([
            "",
            "本轮还没有提交验收申请；测试完成后，由本轮部署机器的负责人执行：",
            "`/request_acceptance`",
        ])
    else:
        lines.extend(["", "如需查询最新进度，执行：", "`/deploy_status`"])
    lines.extend(_upload_link_lines(upload_url))
    return lines


def _review_required_next_action(*, head_change_note: str = "") -> list[str]:
    lines: list[str] = []
    if head_change_note:
        lines.extend([head_change_note, ""])
    lines.extend([
        "当前提交还没有审核和镜像构建结果，现在还不能部署。",
        "请由 PR 作者在本 PR 的评论中执行：",
        "`/request_bot_review`",
        "审核和镜像构建完成后，这里会列出可以部署的机器和对应命令。",
        "如需查询最新进度，执行：",
        "`/deploy_status`",
    ])
    return lines


def _reviewing_next_action() -> list[str]:
    return [
        "当前提交正在审核并构建镜像，现在还不能部署。",
        "请等待审核和镜像构建完成；暂时不需要重复提交命令。",
        "如需查询最新进度，执行：",
        "`/deploy_status`",
    ]


def _succeeded_next_action(
    blocked_hint: str = "", *, is_test_pr: bool = False,
) -> list[str]:
    if blocked_hint:
        # Acceptance passed, but a confirmed running-image mismatch (or an
        # unconfirmed identity/uncertain result) still blocks merging.
        return [
            "验收已经通过，但本轮部署仍有一个待解决的问题：",
            "",
            blocked_hint,
        ]
    if is_test_pr:
        return [
            "本轮测试验收已经通过，部署完成。",
            "测试验证已完成，无需合并。",
            "如需确认最新状态，执行：",
            "`/deploy_status`",
        ]
    return [
        "本轮测试验收已经通过，部署完成。",
        "现在不需要执行部署或测试命令；可以按仓库流程继续合并这个 PR。",
        "如需确认最新状态，执行：",
        "`/deploy_status`",
    ]


def _failed_next_action(
    *, failed_stage: str = "", failure_detail: str = "",
    retry_commands=None,
) -> list[str]:
    """Recovery guidance that only offers commands the handlers accept.

    Acceptance failures must go through a new commit and `/request_bot_review`.
    Deployment failures may only retry with the verified IPs supplied by the
    caller; no historical address or placeholder is ever rendered.
    """
    commands = [
        command for command in (retry_commands or [])
        if isinstance(command, str) and command
    ]
    if failed_stage == "acceptance":
        lines = ["本轮测试验收没有通过。"]
        if failure_detail:
            lines.append(f"失败原因：{_escape(failure_detail)}")
        lines.extend([
            "请先按失败原因修复问题，并提交新的 commit；新提交需要重新审核和构建。",
            "提交新 commit 后由 PR 作者执行：",
            "`/request_bot_review`",
        ])
    else:
        lines = ["本次部署没有完成。"]
        if failure_detail:
            lines.append(f"失败原因：{_escape(failure_detail)}")
        lines.append("请先按失败原因修复问题，并确认目标机器可以正常连接。")
        if commands:
            lines.extend([
                "",
                "当前验证可用的重新审批命令，请由对应机器负责人执行：",
                *[f"`{command}`" for command in commands],
                "",
                "申请部署是可选申请步骤，不是审批前置条件；如需申请，由 PR 作者执行：",
                "`/request_deploy`",
            ])
        else:
            lines.append(
                "当前没有通过验证的可用重新审批地址；请先修复机器配置，"
                "或提交新 commit 后重新触发审核和构建。"
            )
    lines.extend(["", "如需查询最新状态，执行：", "`/deploy_status`"])
    return lines


def _approval_pending_lines(
    machine_groups, components, component_ids: set[str],
    rendered_aliases: set[str], explained_aliases: set[str],
) -> list[str]:
    """Render compatible machines that have no executable approval command.

    A machine is only hidden when it already has a rendered approval command.
    The mere presence of an endpoint dict is not proof that a command exists:
    the address may be shared with another machine, or it may only cover
    already-deployed components. Those machines keep their Owner and
    compatible components, state the real reason and never receive a command.
    """
    component_map = {
        item.get("component_id"): item for item in components or []
        if isinstance(item, dict) and isinstance(item.get("component_id"), str)
    }
    rendered = {alias.casefold() for alias in rendered_aliases}
    explained = {alias.casefold() for alias in explained_aliases}
    lines = []
    seen = set()
    for group in machine_groups if isinstance(machine_groups, (list, tuple)) else []:
        if not isinstance(group, dict):
            continue
        alias = _machine_alias(group)
        folded_alias = alias.casefold()
        if not alias or folded_alias in rendered or folded_alias in seen:
            continue
        compatible_ids = {
            value for value in group.get("compatible_component_ids") or []
            if isinstance(value, str) and value in component_ids
        }
        if not compatible_ids:
            continue
        owner_text = _owner_label(_display_values(group.get("owners")),
                                  mention=False)
        notes = _machine_unavailability_notes(group)
        if notes:
            # A Service blocker outside the static display gate (for example an
            # IP conflict) is shown once with its true reason and no command.
            # Blockers the unavailability section already rendered are skipped.
            if folded_alias in explained:
                continue
            seen.add(folded_alias)
            lines.append(
                f"- `{_escape(alias)}`（负责人：{owner_text}）："
                + "；".join(_escape(note) for note in notes)
            )
            continue
        labels = []
        for component_id in sorted(compatible_ids):
            label = _runtime_component_label(component_map.get(component_id, {}))
            if label:
                labels.append(_escape(label))
        endpoint_scope = []
        for endpoint in group.get("verified_endpoints") or []:
            if not isinstance(endpoint, dict):
                continue
            ip = _canonical_ip(endpoint.get("ip", ""))
            if not ip:
                continue
            endpoint_ids = {
                value for value in endpoint.get("component_ids") or []
                if isinstance(value, str) and value in compatible_ids
            }
            endpoint_scope.append((ip, endpoint_ids))
        seen.add(folded_alias)
        lines.extend([
            f"- `{_escape(alias)}`（负责人：{owner_text}）",
            f"  兼容组件：{'、'.join(labels) or '当前适配组件'}",
        ])
        if endpoint_scope:
            covered_any = False
            for ip, endpoint_ids in endpoint_scope:
                address_labels = [
                    _escape(_runtime_component_label(component_map.get(item, {}))
                            or "当前适配组件")
                    for item in sorted(endpoint_ids)
                ]
                address_labels = [label for label in address_labels if label]
                if address_labels:
                    covered_any = True
                    lines.append(
                        f"  已验证地址 `{_escape(ip)}`："
                        f"{'、'.join(address_labels)}"
                    )
                else:
                    lines.append(
                        f"  已验证地址 `{_escape(ip)}`：未覆盖当前待部署组件"
                    )
            lines.append(
                "  当前审批地址无法唯一绑定到这台机器，暂时不能审批。"
                if covered_any else
                "  当前待部署组件尚未在任何地址通过验证，暂时不能审批。"
            )
        else:
            lines.append("  当前连接及审批条件尚未确认，暂时不能审批。")
    return lines


def _approval_command_lines(
    status: str, deployments, components, machine_groups,
    approval_machine_scope: str | None, *,
    review_valid: bool = True, policy_status=None,
    blocked_hint: str = "",
    pending_component_ids: set[str] | None = None,
) -> list[str]:
    """Approval commands for deploy-ready/deploy-requested, verified IPs only."""
    if not review_valid:
        return [
            "当前提交的审核和镜像构建结果暂时无法确认，现在还不能审批部署。",
            "请等待审核和镜像构建完成；需要重新触发时由 PR 作者执行：",
            "`/request_bot_review`",
            "",
            "如需查询最新状态，执行：",
            "`/deploy_status`",
        ]
    if pending_component_ids is not None:
        component_ids = set(pending_component_ids)
    else:
        component_ids = {
            item.get("component_id") for item in components or []
            if isinstance(item, dict) and isinstance(item.get("component_id"), str)
            and item.get("component_id")
        }
        if status in {"deploy-ready", "deploy-requested"}:
            component_ids -= {
                component_id
                for deployment in deployments or []
                if isinstance(deployment, dict) and deployment.get("phase") == "deployed"
                for component_id in deployment.get("component_ids", [])
                if isinstance(component_id, str) and component_id
            }
    all_rows = _verified_approval_rows(machine_groups, component_ids)
    scoped_alias = (
        approval_machine_scope.strip()
        if isinstance(approval_machine_scope, str) else None
    )
    aliases_by_ip: dict[str, set[str]] = {}
    for row in all_rows:
        aliases_by_ip.setdefault(row["ip"], set()).add(row["alias"])
    rows = [
        row for row in all_rows
        if scoped_alias is None
        or (row["alias"] == scoped_alias
            and aliases_by_ip.get(row["ip"]) == {scoped_alias})
    ]
    if status == "deploy-ready":
        lines = [
            ("当前提交的代码审核和镜像构建都已完成；以下地址通过当前验证，可以审批。"
             if rows else
             "当前没有待部署组件，本轮不需要申请或审批。"
             if not component_ids else
             "当前提交的代码审核和镜像构建已完成，但没有当前验证可用的审批地址，暂时不能审批。")
        ]
        if rows:
            lines.append("请由对应机器的负责人执行下方命令，不要自行改写命令中的机器。")
        elif component_ids:
            lines.append(
                "PR 作者可以选择申请部署；这是可选步骤，不是审批前置条件，申请命令："
            )
            lines.append("`/request_deploy`")
    else:
        lines = [
            ("部署申请已经提交，现在等待对应机器负责人审批。"
             if rows else
             "部署申请已经提交，当前没有待审批的组件，正在等待部署完成。"
             if not component_ids else
             "部署申请已经提交，但当前没有经过验证可用的审批地址；不要重复申请。")
        ]
    if rows and len({row["alias"] for row in rows}) > 1:
        lines.append("有多台兼容机器，请先选择目标机器，再执行该机器对应的完整命令。")
    full_machine_ids = set()
    full_identity_missing = False
    full_machine_aliases = {
        row["alias"] for row in all_rows
        if component_ids and component_ids.issubset(row["component_ids"])
        and (scoped_alias is None
             or aliases_by_ip.get(row["ip"]) == {row["alias"]})
    }
    seen = set()
    command_aliases: set[str] = set()
    group_by_alias = {
        _machine_alias(group).casefold(): group
        for group in machine_groups or []
        if isinstance(group, dict) and _machine_alias(group)
    }
    for row in rows:
        command = f"/approve_deploy machine={row['ip']}"
        if command in seen:
            continue
        seen.add(command)
        command_aliases.add(row["alias"])
        if component_ids and component_ids.issubset(row["component_ids"]):
            if row["physical_id"]:
                full_machine_ids.add(row["physical_id"])
            else:
                full_identity_missing = True
        labels = []
        component_map = {
            item.get("component_id"): item for item in components or []
            if isinstance(item, dict)
        }
        for component_id in sorted(row["component_ids"]):
            label = _runtime_component_label(component_map.get(component_id, {}))
            if label:
                labels.append(_escape(label))
        row_group = group_by_alias.get(row["alias"].casefold())
        unverified_labels = []
        if isinstance(row_group, dict):
            for component_id in sorted({
                value for value in row_group.get("compatible_component_ids") or []
                if isinstance(value, str) and value in component_ids
                and value not in row["component_ids"]
            }):
                label = _runtime_component_label(component_map.get(component_id, {}))
                if label:
                    unverified_labels.append(_escape(label))
        lines.extend([
            "",
            f"- `{_escape(row['alias'])}`（`{_escape(row['ip'])}`）"
            + (f" · {_escape(row['label'])}" if row["label"] else ""),
            f"  负责人：{_owner_label(row['owners'], mention=False)}",
        ])
        if unverified_labels:
            lines.extend([
                f"  已验证组件：{'、'.join(labels) or '当前验证组件'}",
                f"  未验证组件：{'、'.join(unverified_labels)}",
            ])
        else:
            lines.append(f"  兼容组件：{'、'.join(labels) or '当前适配组件'}")
        lines.append(f"  `{command}`")
    if component_ids and not seen:
        if isinstance(policy_status, dict) and policy_status.get("authorized") is not True:
            lines.extend(["", "当前仓库机器授权不可用，暂时不能执行机器审批。"])
        elif (isinstance(policy_status, dict)
              and policy_status.get("machines_configured") is not True):
            lines.extend(["", "当前仓库没有有效的授权机器配置，暂时不能执行机器审批。"])
        # When the component scope is known but no verified command exists, the
        # next-action lead above already states there are no verifiable
        # approval addresses (with the no-duplicate guard); the Agent Core
        # detail below would repeat the same fact, so it is omitted here.
        if blocked_hint:
            lines.extend(["", blocked_hint])
    # All branches append the status query entry exactly once at the end.
    lines.extend(["", "如需查询最新状态，执行：", "`/deploy_status`"])

    # Blocking information for compatible machines that are not online is
    # always shown once the component scope is known, not only when no
    # verified command exists. Only machines carrying the current component
    # scope are enumerated.
    if component_ids:
        display_groups = [
            group for group in machine_groups or []
            if isinstance(group, dict)
            and _approval_display_scope(group)
            and component_ids.intersection(group.get("compatible_component_ids") or [])
            and (scoped_alias is None
                 or _machine_alias(group) == scoped_alias)
        ]
        unavailable, explained_aliases = _unavailability_render(
            display_groups, suppressed_aliases=command_aliases,
        )
        if unavailable:
            lines.extend(["", "机器连通性与阻塞原因：", *unavailable])
        # Machines without an executable command are still shown once: a
        # static blocker keeps its true reason, an ambiguous or already
        # deployed address keeps its Owner and verified scope, and neither
        # ever receives a command. See _approval_pending_lines.
        pending = _approval_pending_lines(
            display_groups, components, component_ids,
            command_aliases,
            explained_aliases,
        )
        if pending:
            lines.extend(["", "机器连接及审批条件尚待确认：", *pending])

    if status == "deploy-ready" and rows:
        lines.extend(["", "可选申请（不是审批前置条件）：", "`/request_deploy`"])
        if (len(full_machine_ids) == 1 and not full_identity_missing
                and (scoped_alias is None
                     or full_machine_aliases == {scoped_alias})):
            lines.extend([
                "",
                "只有一台机器完整兼容所有待部署组件，也可以直接执行：",
                "`/approve_deploy`",
            ])
    return lines


def stage_next_action_lines(
    status: str, *, repo: str = "", pr_number: int = 0,
    upload_public_base_url: str = "", machine_owners=None,
    acceptance_reviewers=None, reviewers_configured: bool = True,
    acceptance_pending: bool = False, evidence_url: str = "",
    blocked_hint: str = "", deployments=None, components=None,
    machine_groups=None, approval_machine_scope=None, attempt=None,
    outcome_uncertain: bool = False, review_valid: bool = True,
    policy_status=None, head_change_note: str = "",
    failed_stage: str = "", failure_detail: str = "",
    retry_commands=None, test_only: bool = False,
    pending_component_ids: set[str] | None = None,
) -> list[str]:
    """Single source of next-step guidance for the whole lifecycle.

    Every lifecycle status resolves to executable guidance; no status returns
    an empty list. Commands are always rendered on their own backticked line,
    and only verified, current addresses are ever offered. ``blocked_hint``
    carries an abnormal sub-state (image drift, unreachable machine, missing
    authorization, unconfirmed identity) so no unmet precondition recommends a
    command that would be rejected.
    """
    if status == "acceptance-required" or (status == "testing" and acceptance_pending):
        return _acceptance_next_action(
            acceptance_reviewers=acceptance_reviewers,
            reviewers_configured=reviewers_configured,
            upload_public_base_url=upload_public_base_url,
            repo=repo, pr_number=pr_number, evidence_url=evidence_url,
            blocked_hint=blocked_hint,
            # The acceptance-required status itself means this round's
            # acceptance request is pending; only a bare testing stage can
            # reach here without one.
            acceptance_pending=(status == "acceptance-required" or acceptance_pending),
        )
    if status == "testing":
        return _testing_next_action(
            False, evidence_url, repo=repo, pr_number=pr_number,
            upload_public_base_url=upload_public_base_url,
            machine_owners=machine_owners, blocked_hint=blocked_hint,
        ).split("\n")
    if status == "review-required":
        return _review_required_next_action(head_change_note=head_change_note)
    if status == "reviewing":
        return _reviewing_next_action()
    if status in {"deploy-ready", "deploy-requested"}:
        return _approval_command_lines(
            status, deployments, components, machine_groups,
            approval_machine_scope,
            review_valid=review_valid, policy_status=policy_status,
            blocked_hint=blocked_hint,
            pending_component_ids=pending_component_ids,
        )
    if status == "deploying":
        command_groups = machine_groups
        if isinstance(approval_machine_scope, str):
            scoped_alias = approval_machine_scope.strip()
            command_groups = [
                group for group in machine_groups
                if isinstance(group, dict) and _machine_alias(group) == scoped_alias
            ] if isinstance(machine_groups, list) else []
        return _deploying_next_action(
            deployments, components, attempt, machine_groups=command_groups,
            outcome_uncertain=outcome_uncertain,
        )
    if status == "succeeded":
        return _succeeded_next_action(blocked_hint=blocked_hint, is_test_pr=test_only)
    if status == "failed":
        return _failed_next_action(
            failed_stage=failed_stage, failure_detail=failure_detail,
            retry_commands=retry_commands,
        )
    return [
        "当前流程状态暂时无法确认，因此不能安全生成下一步操作。",
        "如需查询当前状态，执行：",
        "`/deploy_status`",
    ]

def _deploying_next_action(
    deployments, components, attempt=None, *, machine_groups=None,
    outcome_uncertain: bool = False,
) -> list[str]:
    """Describe the machine and target image in the existing Next action."""
    component_by_id = {
        item.get("component_id"): item for item in components or []
        if isinstance(item, dict) and isinstance(item.get("component_id"), str)
    }
    active_phases = {
        "preflight", "deploying", "executing", "uncertain", "in_progress",
        "in-progress", "running",
    }
    active_rows = [
        row for row in deployments or []
        if isinstance(row, dict)
        and str(row.get("phase") or row.get("status") or "").casefold()
        in active_phases
    ]
    source = active_rows[-1] if active_rows else (
        attempt if isinstance(attempt, dict) else {}
    )
    if (not source and not outcome_uncertain
            and isinstance(deployments, list)):
        # An already matching image can be adopted without a deployment POST.
        # Keep its verified machine and target visible while other components
        # or the final deployment status are being reconciled.
        source = next((row for row in reversed(deployments)
                       if isinstance(row, dict)), {})
    if not source and outcome_uncertain:
        candidates = [
            row for row in _record_rows(machine_groups)
            if isinstance(row, dict) and _machine_alias(row)
            and _field_flag(row, "identity_confirmed") is True
            and _field_flag(row, "repo_authorized", "repository_authorized") is True
            and (_record_value(row, "command_selector")
                 or _field_flag(row, "approval_available", "safe_to_approve") is True)
        ]
        if len(candidates) == 1:
            source = candidates[0]

    machine = source.get("machine") or source.get("alias") or ""
    ip = source.get("ip") or source.get("primary_ip") or source.get("node_host") or ""
    if not ip and isinstance(attempt, dict):
        args = attempt.get("args") if isinstance(attempt.get("args"), dict) else {}
        ip = (attempt.get("ip") or attempt.get("primary_ip")
              or attempt.get("node_host") or args.get("node_host") or "")
    if not machine and isinstance(attempt, dict):
        args = attempt.get("args") if isinstance(attempt.get("args"), dict) else {}
        machine = (
            attempt.get("machine") or attempt.get("alias")
            or args.get("machine") or ""
        )
    machine_label = (
        f"`{_escape(machine)}`（IP `{_escape(ip)}`）" if machine and ip else
        f"`{_escape(machine)}`" if machine else
        f"IP `{_escape(ip)}`" if ip else
        "机器信息暂不可用"
    )

    snapshot = source.get("components", source.get("component_snapshot", []))
    if isinstance(snapshot, dict):
        snapshot = ([snapshot] if "component_id" in snapshot else
                    [dict(item, component_id=key)
                     for key, item in snapshot.items() if isinstance(item, dict)])
    if not isinstance(snapshot, (list, tuple)):
        snapshot = []
    local_components = dict(component_by_id)
    snapshot_ids = []
    for item in snapshot or []:
        if isinstance(item, dict):
            component_id = item.get("component_id")
            if isinstance(component_id, str) and component_id:
                local_components[component_id] = item
                snapshot_ids.append(component_id)

    component_ids = source.get("component_ids") or source.get("pending_component_ids")
    if not component_ids and isinstance(source.get("component_id"), str):
        component_ids = [source["component_id"]]
    if not component_ids:
        component_ids = snapshot_ids
    if not component_ids:
        args = source.get("args") if isinstance(source.get("args"), dict) else {}
        component_ids = args.get("pending_component_ids") or []
    if isinstance(component_ids, str):
        component_ids = [component_ids]
    if not isinstance(component_ids, (list, tuple, set)):
        component_ids = []

    image_lines = []
    for component_id in sorted({
        value for value in component_ids
        if isinstance(value, str) and value
    }):
        component = local_components.get(component_id, {})
        image_ref = (
            component.get("image_ref") or component.get("target_image")
            or source.get("image_ref") or source.get("target_image")
        )
        label = _runtime_component_label(component) or component_id
        image_text = (
            f"`{_escape(image_ref)}`" if image_ref else "目标镜像信息暂不可用"
        )
        image_lines.append(f"- {_escape(label)}：{image_text}")

    if not image_lines:
        args = source.get("args") if isinstance(source.get("args"), dict) else {}
        image_ref = (
            source.get("image_ref") or source.get("target_image")
            or args.get("image_ref") or args.get("target_image")
        )
        image_lines.append(
            f"- 目标镜像：`{_escape(image_ref)}`" if image_ref else
            "- 目标镜像信息暂不可用"
        )

    source_phase = str(source.get("phase") or source.get("status") or "").casefold()
    if outcome_uncertain:
        if machine_label == "机器信息暂不可用":
            lines = ["部署结果还在确认中；当前目标机器的信息暂时无法确认，目标镜像如下。"]
        else:
            lines = [
                f"部署结果还在确认中；当前目标机器为 {machine_label}，目标镜像如下。",
            ]
    elif source_phase == "deployed":
        lines = [
            f"目标镜像已在机器 {machine_label}确认；本轮部署还在汇总其他组件的结果：",
        ]
    elif source_phase == "preflight":
        lines = [
            f"部署条件检查已通过，正在为机器 {machine_label}准备部署请求；"
            "部署请求发送前，部署尚未开始：",
        ]
    elif source:
        if machine_label == "机器信息暂不可用":
            lines = ["正在部署以下目标镜像；机器信息暂时无法确认："]
        else:
            lines = [f"正在向机器 {machine_label}部署以下目标镜像："]
    else:
        lines = ["当前部署还没有完成，机器和目标镜像信息暂时无法确认。"]
    lines.extend(image_lines)
    if outcome_uncertain:
        lines.extend([
            "",
            "部署正在进行，但结果还在等待自动检查确认；不要重复提交审批。",
            "请等待 PR Summary 显示部署结果，不需要重复提交部署命令。",
            "如需查询最新结果，执行：",
            "`/deploy_status`",
        ])
    else:
        lines.extend([
            "",
            "部署正在进行，请等待完成，不要重复提交审批。",
            "请等待 PR Summary 显示部署结果，不需要重复提交部署命令。",
            "如需查询最新进度，执行：",
            "`/deploy_status`",
        ])
    return lines


# ── History helpers ──────────────────────────────────────────────


def _archives_link_block(archives: list[dict]) -> str:
    """Render archived history links."""
    if not archives:
        return ""

    # The heading text is matched verbatim by the service when it preserves
    # published archive links, so only the visible entries are localized.
    lines = ["### Archived history", ""]
    for arch in archives:
        page = arch.get("page", 1)
        url = arch.get("url", "")
        if url:
            lines.append(f"- [第 {page} 页历史归档]({url})")
        else:
            lines.append(f"- 第 {page} 页历史归档")
    lines.append("")
    return "\n".join(lines)

# ── Lifecycle comment builders ───────────────────────────────────


def review_required(
    repo: str, pr_number: int, head_sha: str, last_lifecycle_event: str = "",
) -> str:
    """status: review-required \u2014 initial comment with full 8-step workflow."""
    return _lifecycle_body([
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        "**Status:** `review-required`",
        f"**Bound HEAD:** `{_short(head_sha)}`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines("review-required"),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *_review_required_next_action(),
        "",
        "### 部署进度",
        "",
        "还没有发起部署。",
    ])


def reviewing(
    repo: str, pr_number: int, head_sha: str, last_lifecycle_event: str = "",
) -> str:
    return _lifecycle_body([
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        "**Status:** `reviewing`",
        f"**Bound HEAD:** `{_short(head_sha)}`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines("reviewing"),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *_reviewing_next_action(),
    ])


def deploy_ready(
    repo: str, pr_number: int, head_sha: str,
    builds: list[BuildInfo], last_lifecycle_event: str = "",
    review_evidence: dict | None = None,
    machine_groups: list[dict] | None = None,
    components: list[dict] | None = None,
    approval_machine_scope: str | None = None,
    *, direct_approved: bool = False,
    pending_component_ids: set[str] | None = None,
) -> str:
    build_rows = builds if isinstance(builds, list) else []
    builds_passed = bool(build_rows) and all(
        _field_flag(build, "success") is True
        and _field_flag(build, "deployable") is True
        for build in build_rows
    )
    evidence = review_evidence if isinstance(review_evidence, dict) else {}
    review_passed = (
        type(evidence.get("build_comment_id")) is int
        and evidence.get("build_comment_id", 0) > 0
        and type(evidence.get("code_review_comment_id")) is int
        and evidence.get("code_review_comment_id", 0) > 0
        and evidence.get("resolved_head_sha") == head_sha
    )
    approval_evidence_ready = builds_passed and review_passed
    deployable_components = [
        component for component in components or [] if isinstance(component, dict)
    ]
    if not any(
        isinstance(component.get("component_id"), str) and component.get("component_id")
        for component in deployable_components
    ):
        # Fall back to the deployed build rows so the approval commands still
        # cover exactly the components this HEAD was built for.
        deployable_components = [
            {
                "component_id": _record_value(build, "component_id"),
                "target": _record_value(build, "target", default=""),
                "variant": _record_value(build, "variant", default=""),
                "driver_path": _record_value(build, "driver_path", default=""),
            }
            for build in build_rows
            if _field_flag(build, "success") is True
            and _field_flag(build, "deployable") is True
            and isinstance(_record_value(build, "component_id"), str)
            and _record_value(build, "component_id")
        ]
    group_rows = [group for group in (machine_groups or [])
                  if isinstance(group, dict)]
    lines = [
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        "**Status:** `deploy-ready`",
        f"**Bound HEAD:** `{_short(head_sha)}`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines("deploy-ready", direct_approved=direct_approved),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *stage_next_action_lines(
            "deploy-ready", machine_groups=group_rows,
            components=deployable_components,
            approval_machine_scope=approval_machine_scope,
            review_valid=approval_evidence_ready,
            pending_component_ids=pending_component_ids,
        ),
    ]
    lines.extend(["", "### 构建结果", "", _build_table(builds, components)])
    return _lifecycle_body(lines)


_OWNER_LOGIN_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}\Z")

def _record_value(record, *names, default=None):
    for name in names:
        if isinstance(record, dict) and name in record:
            return record[name]
        if record is not None and hasattr(record, name):
            return getattr(record, name)
    return default


def _record_rows(value, container_names=()):
    if value is None:
        return []
    for name in container_names:
        nested = _record_value(value, name)
        if isinstance(nested, (list, tuple)):
            return list(nested)
    if isinstance(value, dict):
        if any(name in value for name in ("alias", "machine_alias", "machine_name", "machine", "name")):
            return [value]
        rows = []
        display_fields = (
            "index", "number", "brand", "manufacturer", "model", "model_name",
            "alias", "name", "machine_name", "main_ip", "primary_ip", "ip",
            "node_host", "auxiliary_ip", "auxiliary_ips", "aux_ips", "secondary_ips",
            "owner", "owners", "owner_login", "owner_logins", "platform", "platform_name",
            "platforms",
            "authorized", "repository_authorized", "identity_confirmed",
            "agent_core_credentials_available", "agent_core_status",
            "platform_confirmed", "component_compatible",
            "components_compatible", "component_ids", "safe_to_approve", "status",
            "reason", "reasons", "compatibility_status", "duplicate_ip",
            "ip_conflicts",
        )
        for key, row in value.items():
            key_text = str(key)
            try:
                ip_key = str(ipaddress.ip_address(key_text))
            except ValueError:
                ip_key = ""
            if isinstance(row, dict):
                normalized = dict(row)
                if ip_key:
                    normalized.setdefault("ip", ip_key)
                else:
                    normalized.setdefault("alias", key_text)
                rows.append(normalized)
            elif row is not None:
                normalized = {name: getattr(row, name) for name in display_fields
                             if hasattr(row, name)}
                if ip_key:
                    normalized.setdefault("ip", ip_key)
                else:
                    normalized.setdefault("alias", key_text)
                rows.append(normalized)
        return rows
    if isinstance(value, (list, tuple)):
        return list(value)
    try:
        return list(value)
    except TypeError:
        return []


def _machine_inventory_records(value):
    records = _record_rows(value, ("machines", "inventory", "items"))
    if records:
        return records
    try:
        from . import machine_inventory as inventory_module
    except ImportError:
        return []
    for name in ("MACHINE_INVENTORY", "PHYSICAL_MACHINES", "INVENTORY", "_INVENTORY"):
        value = getattr(inventory_module, name, None)
        if value is not None:
            records = _record_rows(value, ("machines", "inventory", "items"))
            if records:
                return records
    return []


def _display_values(value):
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, (list, tuple, set)):
        values = list(value)
    else:
        values = []
    return [str(item).strip() for item in values
            if isinstance(item, str) and item.strip()]


def _field_flag(record, *names):
    value = _record_value(record, *names)
    if type(value) is bool:
        return value
    if isinstance(value, str):
        normalized = value.strip().casefold().replace("_", "-")
        if normalized in {"true", "yes", "authorized", "available", "confirmed",
                          "compatible", "safe", "ready", "reachable", "configured",
                          "present", "exists"}:
            return True
        if normalized in {"false", "no", "unauthorized", "unavailable", "unknown",
                          "unconfirmed", "incompatible", "unsafe", "offline", "missing",
                          "absent", "not-configured", "not-found"}:
            return False
    return None


def _machine_alias(record):
    value = _record_value(record, "alias", "machine_alias", "machine", "machine_name", "name")
    return value.strip() if isinstance(value, str) else ""


def _machine_ip(record):
    # ``ip`` is intentionally empty for some ambiguous repository bindings.
    # Keep looking for the physical primary address or the policy node_host.
    for name in ("main_ip", "primary_ip", "primary_ip_address", "ip", "node_host"):
        value = _record_value(record, name)
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            return value.strip()
    return ""


def _canonical_ip(value):
    if not isinstance(value, str):
        return ""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def _test_only_status(*records):
    for record in records:
        if isinstance(record, (list, tuple)):
            if _test_only_status(*record):
                return True
            continue
        value = _field_flag(record, "test_only", "is_test_only")
        if value is True:
            return True
        title = _record_value(record, "title", "pr_title")
        if isinstance(title, str) and "[test only]" in title.casefold():
            return True
    return False


def _owner_names(*records):
    def clean(values):
        normalized = [value[1:] if value.startswith("@") else value
                      for value in _display_values(values)]
        ignored = {"负责人待配置", "未知", "unknown", "pending", "none"}
        return list(dict.fromkeys(
            value for value in normalized if value.casefold() not in ignored
        ))

    # Repository policy is current for the PR's repository and always takes
    # priority over the shared physical-inventory owner snapshot.
    for record in records:
        owners = clean(_record_value(record, "policy_owners"))
        if owners:
            return owners
    # Some current machine-group records expose policy owners as ``owners``.
    for record in records:
        if _field_flag(record, "repo_authorized") is True:
            owners = clean(_record_value(
                record, "owners", "owner", "owner_login", "owner_logins",
            ))
            if owners:
                return owners
    # Prefer explicit physical owners, then older inventory-compatible fields.
    for record in records:
        owners = clean(_record_value(record, "physical_owners"))
        if owners:
            return owners
    for record in records:
        owners = clean(_record_value(record, "owners", "owner", "owner_login", "owner_logins"))
        if owners:
            return owners
    return []


def _owner_label(owners, *, test_only=False, mention=True):
    labels = []
    for owner in owners:
        if _OWNER_LOGIN_RE.fullmatch(owner):
            labels.append(f"@{owner}" if mention else owner)
        else:
            labels.append(owner.replace("@", "＠"))
    return " ".join(_escape(owner) for owner in labels) if labels else "负责人待配置"


def _machine_diagnostic_rows(value):
    return _record_rows(
        value, ("machines", "machine_diagnostics", "items", "rows"),
    )


def _repo_policy_display_status(repo, status, diagnostics):
    if not isinstance(status, dict):
        status = {}
    if not isinstance(diagnostics, dict):
        diagnostics = {}
    app_authorized = _field_flag(
        status, "github_app_authorized", "app_authorized", "authorized",
    )
    app_state = _record_value(
        status, "github_app_status", "app_status", "installation_status",
        "status", default="",
    )
    app_state_key = str(app_state or "").strip().casefold().replace("-", "_")
    if app_authorized is None:
        app_authorized = app_state_key in {
            "authorized", "installed", "active", "available",
        }
    app_status = (
        "已授权" if app_authorized else
        "GitHub App 未授权" if app_state_key == "unauthorized" else
        "未授权或无法确认"
    )

    def source_label(source):
        return "正式 main" if source == "main" else (
            "服务器本地临时配置" if source == "local_fallback" else ""
        )

    def state_key(value):
        if isinstance(value, dict):
            value = _record_value(value, "status", "state", default="")
        return str(value or "").strip().casefold().replace("-", "_").replace(" ", "_")

    def source_key(value):
        value = state_key(value)
        if value in {"main", "formal_main", "official_main", "repository_main", "github_main"}:
            return "main"
        if value in {"local_fallback", "local", "server_local", "local_candidate"}:
            return "local_fallback"
        return ""

    machines_configured_input = _field_flag(
        status, "machines_configured", "machines_yaml_exists",
    )
    reviewers_configured_input = _field_flag(
        status, "reviewers_configured", "test_reviewers_yaml_exists",
    )
    machines_yaml_state = state_key(status.get("machines_yaml_status"))
    reviewers_yaml_state = state_key(status.get("test_reviewers_yaml_status"))
    machines_source = source_key(status.get("machines_source"))
    reviewers_source = source_key(status.get("test_reviewers_source"))
    last_attempt_status = _record_value(status, "last_attempt_status", default={})
    last_attempt_source = _record_value(status, "last_attempt_source", default={})
    source_sha = _record_value(status, "source_sha", default={})
    if not isinstance(last_attempt_status, dict):
        last_attempt_status = {}
    if not isinstance(last_attempt_source, dict):
        last_attempt_source = {}
    if not isinstance(source_sha, dict):
        source_sha = {}
    machines_attempt = state_key(last_attempt_status.get("machines.yaml"))
    reviewers_attempt = state_key(last_attempt_status.get("test_reviewers.yaml"))
    machines_attempt_source = source_key(last_attempt_source.get("machines.yaml"))
    reviewers_attempt_source = source_key(last_attempt_source.get("test_reviewers.yaml"))
    machines_has_snapshot = bool(
        machines_source and source_sha.get("machines.yaml")
    )
    reviewers_has_snapshot = bool(
        reviewers_source and source_sha.get("test_reviewers.yaml")
    )
    machines_local_state = state_key(_record_value(
        status, "machines_local_candidate_status", "machines_candidate_status",
    ))
    reviewers_local_state = state_key(_record_value(
        status, "test_reviewers_local_candidate_status", "test_reviewers_candidate_status",
    ))
    valid_states = {"configured", "present", "valid", "exists", "loaded", "ready"}
    missing_states = {"missing", "absent", "not_found", "not_configured"}
    invalid_states = {
        "invalid", "corrupt", "malformed", "invalid_local", "invalid_schema",
        "invalid_response",
    }
    unavailable_states = {"unavailable", "network_error", "temporary_error", "fetch_error"}

    def file_configured(configured, source, file_state, local_state):
        if not app_authorized:
            return False
        if file_state in missing_states:
            return False
        if (
            file_state in invalid_states
            or (local_state in invalid_states and source in {"", "local_fallback"})
        ):
            return False
        if file_state in unavailable_states:
            return configured is True and source in {"main", "local_fallback"}
        if file_state in valid_states:
            return configured is not False
        if source == "local_fallback":
            return configured is not False
        return configured is True

    machines_configured = file_configured(
        machines_configured_input, machines_source,
        machines_yaml_state, machines_local_state,
    )
    reviewers_configured = file_configured(
        reviewers_configured_input, reviewers_source,
        reviewers_yaml_state, reviewers_local_state,
    )
    def file_display(
        source, file_state, local_state, configured, attempt, attempt_source,
        has_snapshot,
    ):
        if not app_authorized:
            previous_source = source_label(source)
            return (
                f"{app_status}；上次配置来源：{previous_source}"
                if previous_source and has_snapshot else app_status
            )
        if (
            file_state == "invalid_local"
            or (local_state in invalid_states and source in {"", "local_fallback"})
            or (attempt == "invalid_schema" and attempt_source == "local_fallback")
        ):
            if file_state == "invalid_local" or attempt == "invalid_local":
                return (
                    "服务器本地候选配置无法安全读取，当前没有可用配置。"
                )
            if (attempt == "invalid_schema"
                    and source == "local_fallback" and has_snapshot):
                return (
                    "服务器本地临时配置：正式 main 尚未提供该文件；"
                    "新的本地候选格式无效，继续使用服务器已验证的配置。"
                )
            return (
                "正式 main 尚未提供该文件；服务器本地候选配置无效，"
                "当前没有可用配置。"
            )
        if attempt == "network_error":
            detail = (
                "网络暂时不可用，继续使用上一份可信配置"
                if has_snapshot else "网络暂时不可用，当前没有可用的上一份可信配置"
            )
            source_name = source_label(source)
            return f"{source_name}：{detail}" if source_name else detail
        if attempt == "local_error":
            return (
                "服务器本地候选配置暂不可读取；保留的上一份可信配置授权状态未确认"
                if has_snapshot else "服务器本地候选配置暂不可读取，当前没有可用配置"
            )
        if attempt == "invalid_schema" and attempt_source == "main":
            trusted_source = (
                "服务器本地临时配置" if source == "local_fallback"
                else "正式 main 配置" if source == "main"
                else "配置"
            )
            if has_snapshot:
                return f"正式 main 格式错误，继续使用上一份已验证的{trusted_source}。"
            return "正式配置格式错误，当前没有有效配置"
        if attempt == "invalid_response" or file_state == "invalid_response":
            prior_source = source_label(source)
            return (
                f"正式 main 配置读取响应无效；保留的上一份{prior_source}配置授权状态未确认"
                if has_snapshot and prior_source else
                "正式 main 配置读取响应无效；保留的上一份可信配置授权状态未确认"
                if has_snapshot else "正式仓库配置读取响应无效，当前没有有效配置"
            )
        if file_state in unavailable_states:
            detail = (
                "网络暂时不可用，继续使用上一份可信配置"
                if has_snapshot else "网络暂时不可用，当前没有可用的上一份可信配置"
            )
            label = source_label(source)
            return f"{label}：{detail}" if label else detail
        if file_state in invalid_states:
            label = source_label(source)
            if has_snapshot:
                return f"{label or '正式仓库'} 配置格式错误，继续使用上一份可信配置"
            return f"{label or '正式仓库'} 配置格式错误，当前没有有效配置"
        if file_state == "stale":
            label = source_label(source)
            if has_snapshot:
                return (
                    f"{label} 配置状态已过期，保留上一份可信配置；"
                    "当前授权状态未确认"
                )
            return f"{label} 配置状态已过期，且没有可信快照" if label else (
                "配置状态已过期，当前授权状态未确认"
            )
        if source == "main" and file_state in valid_states and configured:
            return "正式 main：已使用正式仓库 main 配置"
        if (file_state in missing_states and attempt == "not_found"
                and attempt_source == "local_fallback"):
            return "正式 main 尚未提供该文件，服务器本地候选配置也缺失，当前没有可用配置。"
        if file_state in missing_states and attempt == "not_found":
            return "正式 main 尚未提供该文件，服务器本地候选配置也缺失，当前没有可用配置。"
        if source == "local_fallback" and configured:
            return (
                "服务器本地临时配置：正式 main 尚未提供该文件，"
                "当前使用服务器已验证的配置。"
            )
        if source and not configured and has_snapshot:
            label = source_label(source)
            return (
                f"{label} 配置快照状态未确认，保留上一份可信配置；"
                "当前授权状态未确认"
            )
        if file_state == "unauthorized":
            return (
                "GitHub App 未授权" if app_state_key == "unauthorized"
                else "配置读取未授权"
            )
        return "来源或状态未确认"

    machines_status = file_display(
        machines_source, machines_yaml_state, machines_local_state,
        machines_configured, machines_attempt, machines_attempt_source,
        machines_has_snapshot,
    )
    reviewers_status = file_display(
        reviewers_source, reviewers_yaml_state, reviewers_local_state,
        reviewers_configured, reviewers_attempt, reviewers_attempt_source,
        reviewers_has_snapshot,
    )
    machines_main_missing = (
        machines_yaml_state in missing_states and machines_attempt == "not_found"
        and machines_attempt_source in {"main", "local_fallback"}
        and not machines_configured
    )
    authorized_machines = _record_value(
        status, "authorized_machines", "machines",
        default=_record_value(diagnostics, "authorized_machines", "authorized"),
    )
    if isinstance(authorized_machines, dict):
        authorized_aliases = {
            str(alias).strip().casefold() for alias, machine in authorized_machines.items()
            if machine is not False
        }
        authorized_count = len(authorized_aliases)
    elif isinstance(authorized_machines, (list, tuple, set)):
        authorized_aliases = {
            str(_record_value(item, "alias", "name", default=item)).strip().casefold()
            for item in authorized_machines
        }
        authorized_count = len(authorized_aliases)
    else:
        authorized_aliases = set()
        explicit_count = _record_value(
            status, "authorized_machine_count",
            default=_record_value(diagnostics, "authorized_machine_count"),
        )
        authorized_count = (explicit_count if type(explicit_count) is int and explicit_count >= 0
                            else 0 if machines_main_missing else None)
    if machines_configured is False and machines_main_missing:
        authorized_aliases = set()
        authorized_count = 0
    elif not machines_configured:
        authorized_aliases = set()
        authorized_count = None
    reviewers = _display_values(_record_value(
        status, "reviewers", "test_reviewers", "acceptance_reviewers",
    ))
    if reviewers and reviewers_configured:
        if reviewers_source == "local_fallback":
            reviewer_label = (
                "服务器本地临时配置：正式 main 尚未提供该文件，"
                "当前使用服务器已验证的验收人名单"
            )
        elif reviewers_attempt == "network_error" or (
                reviewers_attempt == "invalid_schema"
                and reviewers_attempt_source == "main"):
            reviewer_label = "上次可信验收人名单"
        elif reviewers_source == "main":
            reviewer_label = "当前仓库正式验收人"
        else:
            reviewer_label = "当前加载的验收人名单（来源未确认）"
        reviewer_display = reviewer_label + "：" + "、".join(
            _escape(name) for name in reviewers
        )
    else:
        reviewer_display = "当前仓库已验证验收人：未配置或不可用"
    count_display = str(authorized_count) if authorized_count is not None else "未确认"
    known_no_authorization = bool(
        machines_main_missing
        or machines_configured and authorized_count == 0
    )
    authorization_unknown = bool(
        not app_authorized or not machines_configured
        or authorized_count is None
    )
    return {
        "repo": repo,
        "app_authorized": app_authorized,
        "app_status": app_status,
        "machines_configured": machines_configured is True,
        "machines_configured_known": machines_configured_input is not None,
        "machines_status": machines_status,
        "machines_main_missing": machines_main_missing,
        "known_no_authorization": known_no_authorization,
        "authorization_unknown": authorization_unknown,
        "machines_source": machines_source,
        "test_reviewers_source": reviewers_source,
        "reviewers_configured": reviewers_configured is True,
        "reviewers_status": reviewers_status,
        "authorized_aliases": authorized_aliases,
        "authorized_count": authorized_count,
        "reviewers": reviewers,
        "reviewer_display": reviewer_display,
        "count_display": count_display,
    }


def _runtime_digest(value):
    if not isinstance(value, str) or not value or value.strip() != value:
        return "未取得"
    if re.fullmatch(r"sha256:[0-9a-fA-F]{64}", value):
        return "sha256:" + value.split(":", 1)[1].lower()
    digest = re.fullmatch(r"(.+@)sha256:([0-9a-fA-F]{64})", value)
    if digest:
        value = digest.group(1) + "sha256:" + digest.group(2).lower()
    try:
        return validate_image_ref(value)
    except ValueError:
        # Core reports its running image as a tag (for example ``v1.2.3``),
        # while Driver observations may be complete OCI refs. Accept only a
        # single syntactically valid tag when no repository is present.
        if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}", value):
            return value
        return "未取得"


def _runtime_image_values(check, component):
    is_core = (
        _record_value(component, "target") == "core"
        or _record_value(check, "runtime_id") == "core"
    )
    if is_core:
        target_image = (
            _record_value(check, "target_image", "target_digest")
            or _record_value(component, "image_ref")
        )
        observed_image = (
            _record_value(check, "observed_image")
            or _record_value(check, "running_image")
            or _record_value(check, "current_tag")
            or _record_value(check, "observed_digest")
        )
        return _runtime_digest(target_image), _runtime_digest(observed_image)

    return (
        _runtime_driver_image(
            _record_value(check, "target_image")
            or _record_value(check, "target_digest")
            or _record_value(component, "image_ref")
        ),
        _runtime_driver_image(
            _record_value(check, "observed_image")
            or _record_value(check, "running_image")
            or _record_value(check, "observed_digest")
        ),
    )


def _runtime_driver_image(value):
    if (isinstance(value, str)
            and re.fullmatch(r"sha256:[0-9a-fA-F]{64}", value)):
        return "sha256:" + value.split(":", 1)[1].lower()
    if not isinstance(value, str) or "/" not in value:
        return "未取得"
    return _runtime_digest(value)


def _runtime_core_tag(value):
    if not isinstance(value, str) or not value or value.strip() != value:
        return "未取得"
    if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}", value):
        return value
    if "@sha256:" in value:
        return "未取得"
    slash = value.rfind("/")
    colon = value.rfind(":")
    if colon > slash:
        tag = value[colon + 1:]
        return tag if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}", tag) else "未取得"
    return "未取得"


def _lifecycle_machine_display_context(markdown):
    """Read already-rendered safe machine identities for runtime-only refreshes."""
    result = {}
    if not isinstance(markdown, str):
        return result

    def cells(line):
        values = line.strip().strip("|").split("|")
        return [html.unescape(value.strip()).strip().strip("`").strip()
                for value in values]

    section = ""
    for line in markdown.splitlines():
        if line.startswith("### "):
            heading = line.casefold()
            section = (
                "inventory" if "machine inventory" in heading
                else "compatible" if "compatible machines" in heading
                else ""
            )
            continue
        if not line.startswith("|") or line.lstrip().startswith("|---"):
            continue
        row = cells(line)
        if section == "inventory" and len(row) >= 7:
            alias = row[3]
            if alias and alias.casefold() not in {"别名", "alias"}:
                entry = result.setdefault(alias.casefold(), {})
                entry["alias"] = alias
                entry["primary_ip"] = row[4] if row[4] not in {"—", "未提供"} else ""
                if row[6] and row[6] not in {"—", "负责人待配置"}:
                    entry["owner"] = row[6]
        elif section == "compatible" and len(row) >= 4:
            alias = row[0]
            if not alias or alias.casefold() in {"机器名称", "machine"}:
                continue
            entry = result.setdefault(alias.casefold(), {})
            entry["alias"] = alias
            if row[1] not in {"—", "未提供"}:
                entry["primary_ip"] = row[1]
            if row[2] and row[2] not in {"—", "负责人待配置"}:
                entry["owner"] = row[2]
    return result


def deploy_requested(
    repo: str, pr_number: int, head_sha: str,
    components: list[dict],
    machine_groups: list[dict],
    gate_note: list[str] | None = None,
    deployments: list[dict] | None = None,
    last_lifecycle_event: str = "",
    all_components: list[dict] | None = None,
    component_snapshot: list[dict] | None = None,
    attempt: dict | None = None,
    display_status: str = "deploy-requested",
    machine_inventory=None,
    machine_diagnostics=None,
    repository_policy_status=None,
    runtime_checks=None,
    runtime_machine_groups=None,
    mention_owners: bool = False,
    approval_machine_scope: str | None = None,
    direct_approved: bool = False,
    pending_component_ids: set[str] | None = None,
) -> str:
    """Render a repository-scoped lifecycle with physical and authorized machines."""
    if (not isinstance(display_status, str)
            or display_status not in {"deploy-requested", "deploying"}):
        raise ValueError("display_status must be deploy-requested or deploying")
    inventory_rows = _machine_inventory_records(machine_inventory)
    diagnostic_rows = _machine_diagnostic_rows(machine_diagnostics)
    group_rows = _record_rows(machine_groups)
    runtime_group_rows = (
        _record_rows(runtime_machine_groups)
        if runtime_machine_groups is not None else group_rows
    )
    scoped_alias = (
        approval_machine_scope.strip()
        if isinstance(approval_machine_scope, str) else None
    )
    command_machine_groups = (
        group_rows if scoped_alias is None else [
            group for group in group_rows if _machine_alias(group) == scoped_alias
        ]
    )
    runtime_rows = _record_rows(runtime_checks, ("checks", "runtime_checks", "items"))
    components = components if isinstance(components, list) else []
    component_by_id = {
        item.get("component_id"): item for item in components
        if isinstance(item, dict) and isinstance(item.get("component_id"), str)
    }
    component_ids = {
        item.get("component_id") for item in components
        if isinstance(item, dict) and isinstance(item.get("component_id"), str)
        and item.get("component_id")
    }
    deployed_component_ids = {
        component_id
        for deployment in deployments or []
        if isinstance(deployment, dict) and deployment.get("phase") == "deployed"
        for component_id in deployment.get("component_ids", [])
        if isinstance(component_id, str) and component_id
    }
    remaining_component_ids = component_ids - deployed_component_ids

    # Blocking details are rendered once inside _approval_command_lines for the
    # same pending scope, so this renderer must not enumerate machines again.
    pending_ids = (
        set(pending_component_ids) if pending_component_ids is not None
        else remaining_component_ids
    )
    lines = [
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval — Lifecycle",
        "",
        f"**Status:** <code>{display_status}</code>",
        f"**Bound HEAD:** <code>{_short(head_sha)}</code>",
        f"**Repository:** <code>{_escape(repo)}</code>",
        "",
        "### Workflow",
        "",
        _workflow_lines(display_status, direct_approved=direct_approved),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
    ]
    if display_status == "deploying":
        lines.extend(_deploying_next_action(
            deployments, components, attempt,
            machine_groups=command_machine_groups,
            outcome_uncertain=(
                isinstance(attempt, dict)
                and str(attempt.get("phase", "")).casefold() == "uncertain"
                or any(
                    isinstance(note, str)
                    and ("outcome is uncertain" in note.casefold()
                         or "still being verified" in note.casefold())
                    for note in gate_note or []
                )
            ),
        ))
        seen_commands = set()
    else:
        approval_lines = _approval_command_lines(
            "deploy-requested", deployments, components, group_rows,
            approval_machine_scope,
            pending_component_ids=pending_ids,
        )
        lines.extend(approval_lines)
        seen_commands = {
            match.group(0)
            for line in approval_lines
            for match in re.finditer(
                r"/approve_deploy machine=[A-Za-z0-9_.-]{1,128}", line,
            )
        }

    # The unified next-action guidance already lists blocking reasons for the
    # current component scope; only add the explanatory footer when verified
    # commands exist, never the same reason list twice.
    if display_status != "deploying" and seen_commands:
        lines.extend([
            "",
            "上方命令仅使用 Agent Core 已验证可用的 IP；不可达或未验证的地址不会生成命令。",
        ])

    notes = []
    for note in gate_note or []:
        if not isinstance(note, str):
            continue
        value = note.strip()
        if not value or value.startswith("/approve_deploy machine="):
            continue
        if value.startswith("### "):
            value = value[4:].strip()
        if value and value not in notes:
            notes.append(_safe_display_text(value))
    if notes:
        lines.extend(["", *notes])

    runtime_action = runtime_image_checks_block(
        runtime_rows, components, lifecycle_status=display_status,
        machine_groups=runtime_group_rows, machine_inventory=inventory_rows,
        machine_diagnostics=diagnostic_rows,
        existing_commands=seen_commands,
        approval_machine_scope=approval_machine_scope,
        pending_component_ids=pending_ids,
    )
    if runtime_action:
        lines.extend(["", runtime_action])

    lines.extend([
        "",
        "### 部署进度",
        "",
        _deployment_table(
            deployments, all_components or component_snapshot or components, group_rows,
        ),
    ])
    body = _lifecycle_body(lines)
    return body

def testing(
    repo: str, pr_number: int, head_sha: str,
    deployment_id: str = "", case_result: str = "",
    last_lifecycle_event: str = "",
    deployments: list[dict] | None = None,
    components: list[dict] | None = None,
    machine_groups: list[dict] | None = None,
    attempt: dict | None = None,
    evidence_complete: bool = False,
    deployments_complete: bool | None = None,
    record_test_complete: bool = False,
    acceptance_pending: bool = False,
    acceptance_reviewers_configured: bool = True,
    acceptance_reviewers: list[str] | None = None,
    evidence_url: str = "",
    upload_public_base_url: str = "",
    machine_owners: list[str] | None = None,
    blocked_hint: str = "",
    cos_log_download_url: str = "",
    direct_approved: bool = False,
    runtime_blocked: bool = False,
) -> str:
    # The blocked hint is the single authority: any pending precondition
    # implies the Workflow must not advertise step 7/8 as Next. Callers may
    # not have to pass ``runtime_blocked`` separately.
    runtime_blocked = runtime_blocked or bool(blocked_hint)
    if acceptance_pending:
        next_action = _acceptance_next_action(
            acceptance_reviewers=acceptance_reviewers,
            reviewers_configured=acceptance_reviewers_configured,
            upload_public_base_url=upload_public_base_url,
            repo=repo, pr_number=pr_number, evidence_url=evidence_url,
            blocked_hint=blocked_hint,
            acceptance_pending=True,
        )
    else:
        next_action = _testing_next_action(
            evidence_complete, evidence_url, repo=repo, pr_number=pr_number,
            upload_public_base_url=upload_public_base_url,
            machine_owners=machine_owners, blocked_hint=blocked_hint,
        ).split("\n")
    lines = [
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        ("**Status:** `acceptance-required` · 测试完成 · 待验收"
         if acceptance_pending else "**Status:** `testing`"),
        "",
        f"**Repository:** <code>{_escape(repo)}</code>",
        "",
        "### Workflow",
        "",
        _workflow_lines(
            "testing", evidence_complete=evidence_complete,
            deployments_complete=deployments_complete,
            record_test_complete=record_test_complete,
            direct_approved=direct_approved,
            runtime_blocked=runtime_blocked,
        ),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *next_action,
    ]
    if cos_log_download_url:
        lines.extend([
            "",
            "### 部署日志",
            "",
            f"[下载本轮部署日志](<{cos_log_download_url}>)",
        ])
    return _lifecycle_body(lines)


def succeeded_comment(
    repo: str, pr_number: int, head_sha: str,
    cos_object_key: str = "", cos_bundle_sha256: str = "",
    cos_bundle_size: int = 0, cos_download_url: str = "",
    deployments: list[dict] | None = None,
    components: list[dict] | None = None,
    machine_groups: list[dict] | None = None,
    last_lifecycle_event: str = "",
    blocked_hint: str = "",
    is_test_pr: bool = False,
    direct_approved: bool = False,
) -> str:
    lines = [
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        "**Status:** \u2705 `succeeded`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines("succeeded", direct_approved=direct_approved),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *_succeeded_next_action(blocked_hint=blocked_hint, is_test_pr=is_test_pr),
        "",
    ]
    lines.extend(_cos_evidence_block(cos_object_key, cos_bundle_sha256, cos_bundle_size, cos_download_url))
    return _lifecycle_body(lines)


def failed_comment(
    repo: str, pr_number: int, head_sha: str,
    error: str = "", cos_object_key: str = "", cos_bundle_sha256: str = "",
    cos_bundle_size: int = 0, cos_download_url: str = "",
    last_lifecycle_event: str = "",
    deployments: list[dict] | None = None,
    components: list[dict] | None = None,
    machine_groups: list[dict] | None = None,
    attempt: dict | None = None,
    failed_stage: str = "",
    retry_commands=None,
    direct_approved: bool = False,
) -> str:
    lines = [
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        "**Status:** \u274c `failed`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines(
            "failed", failed_stage=failed_stage, direct_approved=direct_approved,
        ),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *_failed_next_action(
            failed_stage=failed_stage,
            failure_detail=(
                error if error else
                "验收人记录的结果为不通过。"
                if failed_stage == "acceptance" else ""
            ),
            retry_commands=retry_commands,
        ),
    ]
    lines.extend(_cos_evidence_block(cos_object_key, cos_bundle_sha256, cos_bundle_size, cos_download_url))
    if deployments:
        lines.extend(["", "### 部署进度", "", _deployment_table(
            deployments, components, machine_groups,
        )])
    return _lifecycle_body(lines)


def superseded_comment(
    repo: str, pr_number: int, old_head: str, new_head: str,
    last_lifecycle_event: str = "",
) -> str:
    return _lifecycle_body([
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        "**Status:** `review-required`",
        f"**Bound HEAD:** `{_short(new_head)}`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines("review-required"),
        "",
        f"PR 有了新的提交：`{_short(old_head)}` \u2192 `{_short(new_head)}`，"
        "之前的部署已经失效。",
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *_review_required_next_action(
            head_change_note=(
                "当前提交已经更新，之前提交的审核、镜像和部署审批都不能再使用。"
            ),
        ),
        "",
    ])


def uncertain_comment(
    repo: str, pr_number: int, head_sha: str,
    last_lifecycle_event: str = "",
    deployments: list[dict] | None = None,
    components: list[dict] | None = None,
    machine_groups: list[dict] | None = None,
    attempt: dict | None = None,
    direct_approved: bool = False,
) -> str:
    lines = [
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        "**Status:** `deploying`",
        "**Command phase:** `uncertain`",
        f"**Bound HEAD:** `{_short(head_sha)}`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines("deploying", direct_approved=direct_approved),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *_status_next_action(
            "deploying", deployments, components, machine_groups, attempt,
            repo=repo, pr_number=pr_number, outcome_uncertain=True,
        ),
    ]
    if deployments:
        lines.extend(["", "### 部署进度", "", _deployment_table(
            deployments, components, machine_groups,
        )])
    return _lifecycle_body(lines)


def _status_next_action(
    status: str, deployments, components, machine_groups, attempt,
    approval_machine_scope: str | None = None,
    *, repo: str = "", pr_number: int = 0, upload_public_base_url: str = "",
    machine_owners=None, acceptance_reviewers=None,
    reviewers_configured: bool = True, acceptance_pending: bool = False,
    evidence_url: str = "", blocked_hint: str = "",
    review_valid: bool = True, policy_status=None,
    outcome_uncertain: bool = False,
    pending_component_ids: set[str] | None = None,
) -> list[str]:
    """Delegate every lifecycle status to the single next-action generator."""
    return stage_next_action_lines(
        status, repo=repo, pr_number=pr_number,
        upload_public_base_url=upload_public_base_url,
        machine_owners=machine_owners,
        acceptance_reviewers=acceptance_reviewers,
        reviewers_configured=reviewers_configured,
        acceptance_pending=acceptance_pending,
        evidence_url=evidence_url, blocked_hint=blocked_hint,
        deployments=deployments, components=components,
        machine_groups=machine_groups,
        approval_machine_scope=approval_machine_scope, attempt=attempt,
        outcome_uncertain=outcome_uncertain, review_valid=review_valid,
        policy_status=policy_status,
        pending_component_ids=pending_component_ids,
    )

def deploy_status_comment(
    status: str, head_sha: str, repo: str, pr_number: int,
    components: list | None = None,
    deployments: list | None = None,
    cos_object_key: str = "", cos_bundle_sha256: str = "",
    cos_bundle_size: int = 0, cos_download_url: str = "",
    last_lifecycle_event: str = "",
    machine_groups: list[dict] | None = None,
    attempt: dict | None = None,
    approval_machine_scope: str | None = None,
    *, upload_public_base_url: str = "", machine_owners=None,
    acceptance_reviewers=None, reviewers_configured: bool = True,
    acceptance_pending: bool = False, evidence_url: str = "",
    direct_approved: bool = False,
    pending_component_ids: set[str] | None = None,
) -> str:
    lines = [
        BOT_MARKER,
        lifecycle_marker(repo, pr_number),
        "### Deploy Approval \u2014 Lifecycle",
        "",
        f"**Status:** `{status}`",
        f"**Bound HEAD:** `{_short(head_sha)}`",
        f"**Repository:** `{repo}`",
        "",
        "### Workflow",
        "",
        _workflow_lines(status, direct_approved=direct_approved),
        "",
        f"### {NEXT_ACTION_TITLE}",
        "",
        *_status_next_action(
            status, deployments, components, machine_groups, attempt,
            approval_machine_scope=approval_machine_scope,
            repo=repo, pr_number=pr_number,
            upload_public_base_url=upload_public_base_url,
            machine_owners=machine_owners,
            acceptance_reviewers=acceptance_reviewers,
            reviewers_configured=reviewers_configured,
            acceptance_pending=acceptance_pending,
            evidence_url=evidence_url,
            pending_component_ids=pending_component_ids,
        ),
        "",
        "### 部署进度",
        "",
        _deployment_table(deployments, components, machine_groups),
    ]
    lines.extend(_cos_evidence_block(
        cos_object_key, cos_bundle_sha256, cos_bundle_size, cos_download_url,
    ))
    return _lifecycle_body(lines)


def deploying_comment(
    repo: str, pr_number: int, head_sha: str,
    deployments: list[dict] | None = None,
    components: list[dict] | None = None,
    machine_groups: list[dict] | None = None,
    attempt: dict | None = None,
    last_lifecycle_event: str = "",
    direct_approved: bool = False,
) -> str:
    """Full lifecycle body for the service's transient executing phase."""
    details = dict(attempt or {})
    details.setdefault("phase", "executing")
    return deploy_status_comment(
        "deploying", head_sha, repo, pr_number,
        components=components, deployments=deployments,
        machine_groups=machine_groups, attempt=details,
        last_lifecycle_event=last_lifecycle_event,
        direct_approved=direct_approved,
    )


def deploy_help_text(topic: str = "") -> str:
    if topic == "request_bot_review":
        return "\n".join([
            BOT_MARKER,
            "### Deploy Approval — Help: /request_bot_review",
            "",
            "用途：触发当前 HEAD 的代码审查。",
            "执行人：PR 开发者（PR 作者）。",
            "阶段：PR 开放且处于 review-required；审查绑定当前 HEAD。",
            "",
            "命令：`/request_bot_review`",
        ])
    if topic == "request_deploy":
        return "\n".join([
            BOT_MARKER,
            "### Deploy Approval \u2014 Help: /request_deploy",
            "",
            "用途：开发者确认已阅读当前 HEAD 的审查意见并发起部署请求。",
            "",
            "执行人：PR 作者。",
            "阶段：PR 开放且状态为 deploy-ready。",
            "",
            "命令：",
            "`/request_deploy`",
        ])
    if topic == "approve_deploy":
        return "\n".join([
            BOT_MARKER,
            "### Deploy Approval \u2014 Help: /approve_deploy",
            "",
            "用途：审批部署并将其绑定到指定机器。",
            "",
            "执行人：对应机器的负责人，或有 write/maintain/admin 权限的协作者。",
            "阶段：deploy-ready 时可直接审批；deploy-requested 时为常规机器审批阶段。",
            "",
            "请使用 PR Summary 中为兼容机器列出的真实 IP 命令。仅一台机器完全适配时，可使用 `/approve_deploy`；`/request_deploy` 是可选操作。",
        ])
    if topic == "record_test":
        return "\n".join([
            BOT_MARKER,
            "### Deploy Approval \u2014 Help: /record_test",
            "",
            "用途：记录本轮部署验证结果。",
            "",
            "执行人：当前仓库验收名单中的 GitHub 用户；执行 `/record_test` 只使用当前仓库的验收名单。",
            "部署审批权限与最终验收权限相互独立。",
            "请求验收后，Summary 会显示当前仓库有效的 `@账号`；只有这些验收名单账号可以执行 `/record_test`。",
            "阶段：本轮已在 testing 阶段请求验收后。",
            "",
            "参数：",
            "- `/record_test result=pass [summary=\"...\"]`",
            "- `/record_test result=fail [summary=\"...\"]`",
            "- `result=pass` 表示本轮测试成功。",
            "- `result=fail` 表示本轮测试失败。",
            "- `summary` 是测试结果说明（可选）；不要写入凭据或签名链接。",
            "",
            "示例：",
            "- `/record_test result=pass summary=\"视频播放和附件校验通过\"`",
            "- `/record_test result=fail summary=\"视频播放失败，HTTP 403\"`",
            "",
        ])
    return "\n".join([
        BOT_MARKER,
        "### Deploy Approval \u2014 Help",
        "",
        "命令用途、执行人和阶段：",
        "- `/request_bot_review`：触发当前 HEAD 代码审查；PR 作者在开放 PR 的 review-required 阶段执行。",
        "- `/request_deploy`：PR 作者在开放 PR 的 deploy-ready 阶段发起部署请求。",
        "- 机器审批：对应机器的负责人或有 write/maintain/admin 权限的协作者；deploy-ready 时按 Summary 中兼容机器的真实 IP 命令直接审批，仅一台机器完全适配时可使用 `/approve_deploy`；deploy-requested 时按 Summary 的机器 IP 命令常规审批。`/request_deploy` 是可选操作。",
        "- `/request_acceptance`：本轮实际部署机器的负责人在 testing 阶段请求验收；仅更新待验收标记，不结束 testing。",
        "- 当前仓库单独维护自己的验收名单；部署审批权限不会授予验收权限。",
        "- `/record_test result=pass summary=\"视频播放和附件校验通过\"`：当前仓库验收名单中的用户在待验收阶段记录成功。",
        "- `/record_test result=fail summary=\"视频播放失败，HTTP 403\"`：当前仓库验收名单中的用户在待验收阶段记录失败。",
        "- 请求验收后，Summary 会标出当前仓库有效的 `@账号`；只有这些账号可以执行 `/record_test`。",
        "- `/deploy_status`：只读查询当前部署状态，可在任意阶段使用。",
        "- `/deploy_help record_test`：查看验收命令说明；可在任意阶段使用。",
        "",
        "结果含义：`pass`=成功；`fail`=失败；`summary`=测试结果说明（可选）。",
        "",
        "详细帮助：`/deploy_help request_bot_review`、`/deploy_help request_deploy`、`/deploy_help approve_deploy`、`/deploy_help record_test`。",
    ])


def _public_base(value: str) -> str:
    """Accept only a configured, stable public HTTPS origin for Summary links."""
    from .config import is_stable_public_base_url

    return value.rstrip("/") if is_stable_public_base_url(value) else ""


def _evidence_path(repo: str, pr_number: int) -> str:
    parts = repo.split("/")
    if len(parts) != 2 or not all(re.fullmatch(r"[A-Za-z0-9_.-]+", p) and p not in {'.', '..'} for p in parts):
        return ""
    if type(pr_number) is not int or pr_number <= 0:
        return ""
    return f"/api/evidence/{parts[0]}/{parts[1]}/pulls/{pr_number}"


def _trusted_archive_url(url: str, repo: str, pr_number: int, base: str) -> str:
    """Archive input is from trusted discovery, never arbitrary record URLs."""
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.username or parsed.password or any(c in url for c in '\r\n<>"\\'):
            return ""
        prefix = f"/{repo}/"
        if (parsed.scheme == 'https' and parsed.netloc == 'github.com'
                and parsed.path in {prefix + f'issues/{pr_number}', prefix + f'pull/{pr_number}'}
                and re.fullmatch(r'issuecomment-[0-9]+', parsed.fragment) and not parsed.query):
            return url
        if base and url.startswith(base + _evidence_path(repo, pr_number) + '/'):
            return url if not parsed.query and not parsed.fragment else ""
    except (ValueError, TypeError):
        pass
    return ""


def _trusted_github_attachment_url(item: dict) -> str:
    """Return only persisted GitHub-native attachment URLs with trusted provenance."""
    comment_id = item.get("source_comment_id")
    if (type(comment_id) is int and comment_id > 0):
        valid_comment = True
    elif isinstance(comment_id, str) and re.fullmatch(r"[1-9][0-9]{0,19}", comment_id):
        valid_comment = True
    else:
        valid_comment = False
    if not valid_comment or item.get("actor_verified") is not True or item.get("status") != "ready":
        return ""
    value = item.get("source_url")
    if not isinstance(value, str) or len(value) > 2048 or any(c in value for c in '\r\n<>"\\'):
        return ""
    try:
        parsed = urllib.parse.urlsplit(value)
    except (TypeError, ValueError):
        return ""
    if (parsed.scheme != "https" or parsed.netloc != "github.com"
            or parsed.query or parsed.fragment
            or not re.fullmatch(
                r"/user-attachments/(?:assets/[A-Za-z0-9_-]{1,128}|files/[A-Za-z0-9_-]{1,128}/[A-Za-z0-9._~-]+)",
                parsed.path)):
        return ""
    return value


def render_evidence_section(
    repo, pr_number, state, records, archive_links, *, public_base_url="",
    upload_public_base_url="", cos_download_url_expiry=None,
    cos_inline_url_expiry=None,
) -> str:
    """Render current evidence and archived rounds without mutating history.

    Records may be attachment rows, round bundles, or archive_snapshot entries.
    Archive links must come from trusted server-side discovery. COS download
    links are rendered only after the projection and URL signature checks pass.
    The caller supplies evidence_enabled=True in the render state only when
    the configured feature is enabled; absent flags fail closed for API links.
    """
    from .evidence_models import round_id_for_state

    state = state or {}
    head = state.get("head_sha", "")
    try:
        current_round = round_id_for_state(state)
    except ValueError:
        current_round = state.get("round_id", "")
    def valid_round_binding(bound_head, bound_round):
        return (isinstance(bound_head, str)
                and re.fullmatch(r"[0-9a-f]{40}", bound_head) is not None
                and isinstance(bound_round, str)
                and re.fullmatch(re.escape(bound_head) + r"-[0-9]+", bound_round) is not None)

    show_current_round = (
        state.get("status") in {"testing", "succeeded", "failed"}
        and valid_round_binding(head, current_round)
    )
    base = _public_base(public_base_url)
    if not base.startswith("https://"):
        base = ""
    from .config import is_evidence_ingress_url
    upload_base = (
        upload_public_base_url.rstrip("/")
        if is_evidence_ingress_url(upload_public_base_url) else ""
    )
    enabled = (state.get("evidence_enabled", state.get("enabled", False)) is True
               and state.get("enabled", True) is not False)
    api = _evidence_path(repo, pr_number)
    if not enabled or not api:
        base = ""
        upload_base = ""
    def attachment_list_matches(items, key):
        return (isinstance(items, list) and all(
            isinstance(item, dict)
            and item.get("head_sha", key[0]) == key[0]
            and item.get("round_id", key[1]) == key[1]
            for item in items
        ))

    current_attachments = state.get("attachments")
    groups = {(head, current_round): dict(
        state, attachments=list(current_attachments) if isinstance(current_attachments, list) else [],
        attachment_details_complete=attachment_list_matches(current_attachments, (head, current_round)),
        attachment_details_unreadable=(
            "attachments" in state
            and not attachment_list_matches(current_attachments, (head, current_round))
        ),
    )}
    if isinstance(records, dict):
        records = records.get("rounds", records.get("records", records.get("attachments", [])))
    archive_links = list(archive_links or [])
    trusted_archive_urls = list(dict.fromkeys(
        url for link in archive_links if isinstance(link, dict)
        for url in [_trusted_archive_url(link.get("url", ""), repo, pr_number, base)]
        if url
    ))
    entries = list(records or []) + [a for a in archive_links if isinstance(a, dict) and "snapshot" in a]
    for envelope in entries:
        row = envelope
        if not isinstance(row, dict):
            continue
        if isinstance(row.get("data"), dict):
            row = row["data"]
        snapshot = row.get("snapshot", row)
        if not isinstance(snapshot, dict):
            continue
        sources = (envelope, row, snapshot)
        declared_repos = [source.get("repo") for source in sources if source.get("repo") is not None]
        declared_prs = [source.get("pr_number") for source in sources if source.get("pr_number") is not None]
        if (not declared_repos or not declared_prs
                or any(value != repo for value in declared_repos)
                or any(type(value) is not int or value != pr_number for value in declared_prs)):
            continue
        row_head, snapshot_head = row.get("head_sha"), snapshot.get("head_sha")
        row_round, snapshot_round = row.get("round_id"), snapshot.get("round_id")
        if (row_head is not None and snapshot_head is not None and row_head != snapshot_head
                or row_round is not None and snapshot_round is not None and row_round != snapshot_round):
            continue
        h = row_head if row_head is not None else snapshot_head
        r = row_round if row_round is not None else snapshot_round
        if not valid_round_binding(h, r):
            continue
        key = (h, r)
        trusted_archive_round_number = (
            envelope.get("round_number")
            if isinstance(envelope, dict) and isinstance(envelope.get("snapshot"), dict)
            else None
        )
        group = groups.setdefault(key, {
            "attachments": [], "attachment_details_complete": False,
            "attachment_details_unreadable": False,
        })
        if "snapshot" in row or "attachments" in row or "deployments" in row:
            attachments = list(group.get("attachments") or [])
            details_complete = group.get("attachment_details_complete") is True
            if key != (head, current_round):
                capability = group.get("capability")
                group.update({k: v for k, v in snapshot.items() if k != "round_number"})
                group.update({k: v for k, v in row.items()
                              if k not in {"snapshot", "round_number"}})
                if (type(trusted_archive_round_number) is int
                        and trusted_archive_round_number > 0):
                    group["round_number"] = trusted_archive_round_number
                if not group.get("capability") and capability:
                    group["capability"] = capability
            snapshot_attachments = snapshot.get("attachments")
            row_attachments = row.get("attachments")
            if isinstance(snapshot_attachments, list):
                group["attachments"] = attachments + snapshot_attachments
                snapshot_complete = attachment_list_matches(snapshot_attachments, key)
                details_complete = details_complete or snapshot_complete
                group["attachment_details_unreadable"] |= not snapshot_complete
            else:
                group["attachments"] = attachments
                group["attachment_details_unreadable"] |= "attachments" in snapshot
            if row is not snapshot and isinstance(row_attachments, list):
                group["attachments"].extend(row_attachments)
                row_complete = attachment_list_matches(row_attachments, key)
                details_complete = details_complete or row_complete
                group["attachment_details_unreadable"] |= not row_complete
            elif row is not snapshot and "attachments" in row:
                group["attachment_details_unreadable"] = True
            attachment_records = row.get("attachment_records")
            if isinstance(attachment_records, list):
                records_complete = True
                for record in attachment_records:
                    if isinstance(record, dict) and record.get("kind") == "operation":
                        continue
                    if not isinstance(record, dict) or record.get("kind") != "attachment":
                        records_complete = False
                        group["attachment_details_unreadable"] = True
                        continue
                    data = record.get("data")
                    if (not isinstance(data, dict)
                            or data.get("repo") != repo
                            or type(data.get("pr_number")) is not int
                            or data.get("pr_number") != pr_number
                            or data.get("head_sha") != key[0]
                            or data.get("round_id") != key[1]):
                        records_complete = False
                        group["attachment_details_unreadable"] = True
                        continue
                    group["attachments"].append(data)
                details_complete = details_complete or records_complete
            elif "attachment_records" in row:
                group["attachment_details_unreadable"] = True
            group["attachment_details_complete"] = details_complete
        else:
            group.setdefault("attachments", []).append(row)

    def stable_attachment_access_url(item, key, origin, action):
        """Build a scoped attachment URL; the route signs private COS on click."""
        if (not isinstance(item, dict) or not origin or not api
                or item.get("status") != "ready" or item.get("deleted_at")
                or item.get("cos_projection_verified") is not True
                or item.get("cos_content_verified") is not True
                or item.get("head_sha") != key[0] or item.get("round_id") != key[1]
                or not isinstance(item.get("sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None):
            return ""
        attachment_id = item.get("attachment_id")
        capability = item.get("download_capability")
        size = item.get("size")
        if (not isinstance(attachment_id, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", attachment_id) is None
                or not isinstance(capability, str) or not capability
                or len(capability) > 2048
                or isinstance(size, bool) or not isinstance(size, int)
                or not 1 <= size <= 512 * 1024 * 1024
                or any(char.isspace() or ord(char) < 32 for char in capability)):
            return ""
        path = api + "/attachments/" + urllib.parse.quote(attachment_id, safe="") + "/" + action
        return origin + path + "?" + urllib.parse.urlencode({"cap": capability})

    def stable_attachment_download_url(item, key, origin):
        return stable_attachment_access_url(item, key, origin, "download")

    def stable_attachment_preview_url(item, key, origin):
        return stable_attachment_access_url(item, key, origin, "preview")

    def projection_cos_url(item, key, field):
        """Return a server-validated COS link for Summary display."""
        if (not isinstance(item, dict) or not callable(cos_download_url_expiry)
                or item.get("status") != "ready" or item.get("deleted_at")
                or item.get("cos_projection_verified") is not True
                or item.get("cos_content_verified") is not True
                or item.get("head_sha") != key[0] or item.get("round_id") != key[1]):
            return ""
        url = item.get(field)
        object_key = item.get("object_key")
        filename = item.get("filename")
        attachment_id = item.get("attachment_id")
        if (not isinstance(url, str) or not url or len(url) > 4096
                or not isinstance(object_key, str) or not object_key
                or not isinstance(filename, str) or not filename
                or not isinstance(attachment_id, str) or not attachment_id):
            return ""
        validator = (cos_inline_url_expiry if field == "cos_preview_url"
                     and callable(cos_inline_url_expiry)
                     else cos_download_url_expiry)
        try:
            expiry = validator(
                url, key=object_key, filename=filename,
                attachment_id=attachment_id,
            )
        except (TypeError, ValueError):
            return ""
        return url if type(expiry) is int and expiry > int(time.time()) else ""

    def latest_attachments(group, key):
        latest_items = {}
        for offset, item in enumerate(group.get("attachments", [])):
            if not isinstance(item, dict):
                continue
            if (item.get("head_sha", key[0]) != key[0]
                    or item.get("round_id", key[1]) != key[1]):
                continue
            identity = item.get("attachment_id") or item.get("id") or f"record-{offset}"
            previous = latest_items.get(identity)
            # Immutable archives may contain earlier revisions after the live
            # tombstone. Deletion always wins over an old ready revision.
            rank = lambda row: 4 if row.get("deleted_at") or row.get("status") == "deleted" else 3 if row.get("status") == "ready" else 1
            if previous is None or rank(item) >= rank(previous):
                latest_items[identity] = item
        return list(latest_items.values())

    def is_internal_test_note(item):
        if not isinstance(item, dict) or item.get("actor_verified") is not True:
            return False
        actor = item.get("actor_login") or item.get("actor") or item.get("uploader")
        if not isinstance(actor, str) or actor.casefold() != "4pd-pr-assistant[bot]":
            return False
        candidates = [item.get("note")]
        if item.get("status") == "text":
            candidates.extend([item.get("text"), item.get("filename")])
        templates = {
            "server-side cos multipart acceptance",
            "server-side 20mb h.264 cos transport acceptance",
        }
        for note in candidates:
            if not isinstance(note, str):
                continue
            normalized = " ".join(note.split()).casefold()
            for template in templates:
                suffix = normalized[len(template):] if normalized.startswith(template) else None
                if suffix is not None and (not suffix or suffix[0] in " :;,.!?…-"):
                    return True
        return False

    def visible_attachments(group, key):
        return [item for item in latest_attachments(group, key)
                if not (item.get("status") == "text" and is_internal_test_note(item))]

    def only_hidden_internal_notes(group, key):
        items = latest_attachments(group, key)
        return bool(items) and all(
            item.get("status") == "text" and is_internal_test_note(item)
            for item in items
        )

    def parsed_timestamp(value):
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            return _dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None

    def safe_note_text(value):
        from .evidence_builder import _redact_secrets

        value = _redact_secrets(value)
        value = re.sub(
            r'(?i)((?:x-evidence-secret|x-evidence-client-key|evidence-capability|capability|cap)\s*[=:]\s*)[^\s&;]+',
            r'\1[REDACTED]', value)

        def redact_url(match):
            url = match.group(0)
            try:
                return "[签名链接已省略]" if urllib.parse.urlsplit(url).query else url
            except ValueError:
                return "[链接已省略]"

        return re.sub(r"https?://[^\s<>()]+", redact_url, value)

    def summary_time(value):
        parsed = parsed_timestamp(value)
        if parsed is None:
            return "时间未知"
        if parsed.tzinfo is not None and parsed.utcoffset() is not None:
            return parsed.astimezone(_BEIJING).strftime("%Y-%m-%d %H:%M") + "（北京时间）"
        # Preserve naive historical wall time without assigning it a timezone.
        return parsed.strftime("%Y-%m-%d %H:%M")

    def sortable_time(value):
        parsed = parsed_timestamp(value)
        if parsed is None:
            return (0, "")
        if parsed.tzinfo is not None and parsed.utcoffset() is not None:
            return (2, parsed.astimezone(_dt.timezone.utc).timestamp())
        return (1, parsed.isoformat())

    def first_valid_time(*values):
        for value in values:
            if parsed_timestamp(value) is not None:
                return value
        return None

    def round_label(group, *, historical=False):
        round_number = group.get("round_number")
        if type(round_number) is int and round_number > 0:
            return f"第 {round_number} 轮"
        return "历史轮次" if historical else "第 1 轮"

    def round_status(group, key):
        request = group.get("acceptance_request")
        if (group.get("status") == "testing" and isinstance(request, dict)
                and request.get("status") == "pending"
                and request.get("head_sha") == key[0]
                and request.get("round_id") == key[1]):
            return "测试完成 · 待验收"
        return {
            "testing": "测试中", "succeeded": "已通过", "failed": "未通过",
            "review-required": "待审查", "reviewing": "审查中",
            "deploy-ready": "待部署", "deploy-requested": "等待部署审批",
            "deploying": "正在部署", "deployed": "已部署", "cancelled": "已取消",
        }.get(group.get("status"), "状态未知")

    def render_round(key, group, *, historical=False):
        h, r = key
        test_result = group.get("test_result")
        result_labels = {"pass": "通过", "fail": "失败"}
        items = visible_attachments(group, key)
        items.sort(key=lambda item: sortable_time(first_valid_time(
            item.get("created_at"), item.get("uploaded_at"))), reverse=True)
        # Testing entered at a known point in time, not at the round's
        # beginning: a Summary written while reviewing must not claim the
        # round started when the PR was first submitted.
        # Preserve testing_started_at even after the round leaves "testing"
        # status (succeeded / failed) so archived rounds keep the real test
        # time. Fallback: deploy-complete history event → round_started_at.
        started = None
        if group.get("testing_started_at"):
            started = group["testing_started_at"]
        else:
            started = first_valid_time(group.get("round_started_at"), group.get("started_at"))
        lines = [
            f"**Commit：** `{_escape(h)}`",
            f"**状态：** {_escape(round_status(group, key))}",
            f"**测试时间：** {_escape(summary_time(started))}",
        ]
        if isinstance(test_result, str) and test_result in result_labels:
            lines.extend(["", f"**验收结果：** {result_labels[test_result]}"])
        valid_items = []
        for item in items:
            if not isinstance(item, dict):
                continue
            if item.get("deleted_at") or item.get("status") == "deleted":
                continue
            if item.get("status") == "text" or item.get("evidence_kind") == "note":
                continue
            filename = item.get("filename")
            if not isinstance(filename, str) or not filename.strip():
                continue
            suffix = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            if suffix not in {"mp4", "webm", "png", "jpg", "jpeg", "webp", "gif"}:
                continue
            download_url = stable_attachment_download_url(
                item, key, base or upload_base)
            if not download_url:
                download_url = projection_cos_url(item, key, "cos_download_url")
            if not download_url:
                continue
            preview_url = ""
            if suffix in {"png", "jpg", "jpeg", "webp", "gif"}:
                preview_url = stable_attachment_preview_url(
                    item, key, base or upload_base)
                if not preview_url:
                    preview_url = projection_cos_url(item, key, "cos_preview_url")
                if not preview_url:
                    continue
            size = item.get("size")
            if isinstance(size, bool) or not isinstance(size, int) or size < 1:
                continue
            uploaded_at = (
                "时间未记录"
                if item.get("_projection_date_only") is True
                else summary_time(first_valid_time(
                    item.get("created_at"), item.get("uploaded_at"),
                ))
            )
            valid_items.append((
                filename.strip(), size, uploaded_at, download_url, preview_url,
                suffix in {"mp4", "webm"},
            ))
        if valid_items:
            # One card per file actually uploaded in this exact PR/HEAD/round:
            # the name is the direct file link, images additionally show their
            # own preview. Nothing is repeated and no upload page is linked.
            for filename, size, uploaded_at, download_url, preview_url, is_video in valid_items:
                link_label = "下载视频" if is_video else "下载图片"
                lines.extend([
                    "",
                    (f"**`{_escape(filename)}`** · {_human_size(size)} · "
                     f"{_escape(uploaded_at)} · [{link_label}](<{download_url}>)"),
                ])
                if not is_video and preview_url:
                    lines.append(f"![{_escape(filename)}](<{preview_url}>)")
        # Deployment log download for the current round. When a round deployed
        # to more than one machine, every trusted ready log is linked per
        # machine; a single-machine round keeps the exact original one-line
        # "下载本轮部署日志" display unchanged.
        machine_log_urls = group.get("deployment_log_urls")
        if isinstance(machine_log_urls, dict):
            machine_log_urls = {
                machine: url for machine, url in machine_log_urls.items()
                if isinstance(machine, str) and machine.strip()
                and isinstance(url, str) and url.strip()
            }
        else:
            machine_log_urls = {}
        log_url = group.get("cos_log_download_url")
        if len(machine_log_urls) > 1:
            lines.extend(["", "### 部署日志", ""])
            for machine in sorted(machine_log_urls):
                lines.append(
                    f"**`{_escape(machine)}`** · "
                    f"[下载本轮部署日志](<{machine_log_urls[machine]}>)"
                )
        elif isinstance(log_url, str) and log_url.strip():
            lines.extend([
                "",
                "### 部署日志",
                "",
                f"[下载本轮部署日志](<{log_url}>)",
            ])
        return lines

    def round_summary(key, group):
        timestamp = first_valid_time(
            group.get("round_started_at"), group.get("started_at"),
        )
        current = key == (head, current_round)
        if current:
            round_number = group.get("round_number")
            if not (type(round_number) is int and round_number > 0):
                known_numbers = [
                    groups[k].get("round_number")
                    for k in groups
                    if k != current_key
                    and type(groups[k].get("round_number")) is int
                    and groups[k].get("round_number") > 0
                ]
                if known_numbers:
                    round_number = max(known_numbers) + 1
                else:
                    historical_count = len([k for k in groups if k != current_key and valid_round_binding(k[0], k[1])])
                    round_number = historical_count + 1
            label = f"第 {round_number} 轮"
        else:
            round_number = group.get("round_number")
            if type(round_number) is int and round_number > 0:
                label = f"第 {round_number} 轮"
            else:
                label = "历史轮次"
        return (f"<summary>{_escape(label)}"
                f" · {_escape(round_status(group, key))} · {_escape(summary_time(timestamp))}</summary>")

    def round_sort_time(key):
        group = groups[key]
        round_number = group.get("round_number")
        value = first_valid_time(
            group.get("round_started_at"), group.get("started_at"),
            group.get("created_at"), group.get("archived_at"), group.get("ended_at"),
        )
        trusted_number = round_number if type(round_number) is int and round_number > 0 else 0
        return (trusted_number, sortable_time(value))

    current_key = (head, current_round)
    round_blocks = []

    if show_current_round and current_key in groups:
        summary_line = round_summary(current_key, groups[current_key])
        round_content = render_round(current_key, groups[current_key], historical=False)
        content_str = "\n".join(round_content).strip()
        round_blocks.append(f"<details open>\n{summary_line}\n\n{content_str}\n\n</details>")

    historical_keys = [
        k for k in groups.keys()
        if k != current_key and valid_round_binding(k[0], k[1])
    ]
    historical_keys.sort(key=round_sort_time, reverse=True)
    for k in historical_keys:
        summary_line = round_summary(k, groups[k])
        round_content = render_round(k, groups[k], historical=True)
        content_str = "\n".join(round_content).strip()
        round_blocks.append(f"<details>\n{summary_line}\n\n{content_str}\n\n</details>")

    lines = ["<!-- deploy-approval-evidence:start -->"]
    if round_blocks:
        lines.append("\n\n".join(round_blocks))
    lines.append("<!-- deploy-approval-evidence:end -->")
    return "\n".join(lines)
