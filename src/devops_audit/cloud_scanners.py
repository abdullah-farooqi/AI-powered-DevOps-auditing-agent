"""Cloud, OIDC, GitOps, Helm, CloudFormation, and SLSA supply-chain scanners."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import yaml

from .report import FindingStore
from .scanners import StageResult, _find_line, _read_text, _record_file

_STATIC_CLOUD_CRED_RE = re.compile(
    r"\b(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|AZURE_CREDENTIALS)\b"
)
_OIDC_SIGNALS = (
    "id-token",
    "aws-actions/configure-aws-credentials",
    "google-github-actions/auth",
    "azure/login",
)
_RELEASE_PUSH_RE = re.compile(
    r"(?i)(?:docker\s+push|twine\s+upload|npm\s+publish|poetry\s+publish|helm\s+push)"
)
_ATTEST_SIGNALS = (
    "actions/attest-build-provenance",
    "slsa-github-generator",
    "cosign",
    "sigstore/cosign-installer",
)
_K8S_WORKLOAD_KINDS = frozenset(
    {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
)
_CFN_SENSITIVE_PORTS = {22, 3389, 5432, 3306, 27017, 6379}
_SHA256_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}\b")


def _extract_triggers(data: dict[str, Any]) -> list[str]:
    triggers = data.get("on", data.get(True, {}))
    if isinstance(triggers, dict):
        return [str(k) for k in triggers]
    if isinstance(triggers, list):
        return [str(k) for k in triggers]
    return [str(triggers)] if triggers else []


def _has_id_token_write(data: dict[str, Any], job: dict[str, Any]) -> bool:
    for scope in (job.get("permissions"), data.get("permissions")):
        if isinstance(scope, dict) and str(scope.get("id-token", "")).lower() == "write":
            return True
    return False


def _yaml_documents(text: str) -> list[dict[str, Any]]:
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return []
    return [doc for doc in docs if isinstance(doc, dict)]


def _pod_spec_from_workload(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(doc.get("kind", ""))
    if kind == "Pod":
        spec = doc.get("spec")
        return spec if isinstance(spec, dict) else None
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "CronJob":
        for key in ("jobTemplate", "spec", "template", "spec"):
            spec = spec.get(key) if isinstance(spec, dict) else None
        return spec if isinstance(spec, dict) else None
    if kind in _K8S_WORKLOAD_KINDS:
        template = spec.get("template")
        spec = template.get("spec") if isinstance(template, dict) else None
        return spec if isinstance(spec, dict) else None
    return None


def _has_action_prefix(action_ref: str, banned_actions: set[str]) -> str | None:
    ref_lower = action_ref.strip().lower()
    repo_part = ref_lower.split("@", 1)[0]
    for banned in banned_actions:
        if ref_lower == banned or repo_part == banned or repo_part.startswith(banned.rstrip("/") + "/"):
            return banned
    return None


def scan_cloud_ci_oidc(
    workspace: Any,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
    *,
    banned_actions: set[str] | None = None,
) -> StageResult:
    """Detect static cloud secrets vs. OIDC, missing SLSA provenance/signing, and banned actions."""
    started = time.monotonic()
    ci_files = [
        p
        for p in paths
        if (p.startswith(".github/workflows/") and Path(p).suffix.lower() in {".yml", ".yaml"})
        or Path(p).name in {".gitlab-ci.yml", ".gitlab-ci.yaml"}
    ]
    found = 0
    banned = {item.lower() for item in banned_actions} if banned_actions else set()

    for rel in ci_files:
        text = _read_text(workspace, rel)
        if text is None:
            continue
        docs = _yaml_documents(text)
        if not docs:
            continue
        data = docs[0]
        lines = text.splitlines()
        is_gitlab = Path(rel).name.startswith(".gitlab-ci")
        lower_text = text.lower()

        if is_gitlab:
            cred_match = _STATIC_CLOUD_CRED_RE.search(text)
            if cred_match and "id_tokens:" not in lower_text:
                loc = _find_line(lines, cred_match.group(0))
                if loc and _record_file(
                    workspace, findings, rule_id="SEC-031", category="security", severity="medium",
                    file_path=rel, line=loc[0], snippet=loc[1],
                    description=f"GitLab CI references static cloud credential '{cred_match.group(0)}' without OIDC id_tokens.",
                    evidence="Long-lived cloud keys increase blast radius if a pipeline runner is compromised.",
                    recommendation="Adopt GitLab CI OIDC 'id_tokens:' federated authentication with short-lived role credentials.",
                ):
                    found += 1
                    recorded.append(f"SEC-031 ({rel}:{loc[0]})")
            continue

        triggers = _extract_triggers(data)
        jobs = data.get("jobs", {})
        if not isinstance(jobs, dict):
            continue

        workflow_has_attest = any(sig in lower_text for sig in _ATTEST_SIGNALS)
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                continue
            has_oidc_perm = _has_id_token_write(data, job)
            job_pushes_artifact = False
            push_loc: tuple[int, str] | None = None

            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                run = step.get("run")
                step_with = step.get("with", {}) if isinstance(step.get("with"), dict) else {}

                if isinstance(uses, str) and banned:
                    matched_ban = _has_action_prefix(uses, banned)
                    if matched_ban:
                        loc = _find_line(lines, uses)
                        if loc and _record_file(
                            workspace, findings, rule_id="SEC-037", category="security", severity="high",
                            file_path=rel, line=loc[0], snippet=loc[1],
                            description=f"Workflow uses policy-banned action '{uses}' (matched '{matched_ban}').",
                            evidence="Action matches the repository's banned_actions policy list.",
                            recommendation=f"Remove '{uses}' or replace it with an approved alternative.",
                        ):
                            found += 1
                            recorded.append(f"SEC-037 ({rel}:{loc[0]})")

                # Static cloud credentials check inside env / with / run
                serialized_step = json.dumps({"env": step.get("env"), "with": step_with, "run": run}, default=str)
                cred_match = _STATIC_CLOUD_CRED_RE.search(serialized_step)
                if cred_match and not has_oidc_perm:
                    loc = _find_line(lines, cred_match.group(0))
                    hint = "Prefer OIDC federation ('permissions: id-token: write') with short-lived role assumption."
                    if any(sig in lower_text for sig in _OIDC_SIGNALS):
                        hint = "Add 'id-token: write' and switch from static keys to OIDC role assumption."
                    if loc and _record_file(
                        workspace, findings, rule_id="SEC-031", category="security", severity="medium",
                        file_path=rel, line=loc[0], snippet=loc[1],
                        description=f"Job '{job_name}' uses static cloud credential '{cred_match.group(0)}' without OIDC (id-token: write).",
                        evidence="Long-lived cloud keys stored in CI secrets expand compromise blast radius.",
                        recommendation=hint,
                    ):
                        found += 1
                        recorded.append(f"SEC-031 ({rel}:{loc[0]})")

                if (
                    isinstance(uses, str)
                    and uses.startswith("docker/build-push-action@")
                    and step_with.get("push") is True
                ):
                    job_pushes_artifact = True
                    push_loc = _find_line(lines, uses)
                elif isinstance(run, str) and _RELEASE_PUSH_RE.search(run):
                    match = _RELEASE_PUSH_RE.search(run)
                    job_pushes_artifact = True
                    push_loc = _find_line(lines, match.group(0)) if match else push_loc

            if (
                job_pushes_artifact
                and not workflow_has_attest
                and push_loc
                and _record_file(
                    workspace, findings, rule_id="BUILD-001", category="build_release", severity="medium",
                    file_path=rel, line=push_loc[0], snippet=push_loc[1],
                    description=f"Job '{job_name}' publishes artifacts without SLSA provenance or Cosign signing.",
                    evidence=f"Triggers [{', '.join(triggers)}] publish artifacts without attestation/signing steps.",
                    recommendation="Add actions/attest-build-provenance and keyless Sigstore Cosign signing using OIDC.",
                )
            ):
                found += 1
                recorded.append(f"BUILD-001 ({rel}:{push_loc[0]})")

    return StageResult(
        "cloud_ci_oidc",
        "findings" if found else "passed",
        int((time.monotonic() - started) * 1000),
        len(ci_files),
        found,
    )


def _check_k8s_doc(
    workspace: Any,
    findings: FindingStore,
    rel: str,
    lines: list[str],
    doc: dict[str, Any],
    recorded: list[str],
) -> int:
    found = 0
    pod_spec = _pod_spec_from_workload(doc)
    if pod_spec is None:
        return 0
    pod_sec = pod_spec.get("securityContext", {})
    pod_non_root = isinstance(pod_sec, dict) and pod_sec.get("runAsNonRoot") is True

    containers = pod_spec.get("containers", [])
    if not isinstance(containers, list):
        return 0
    for container in containers:
        if not isinstance(container, dict):
            continue
        cname = str(container.get("name", "container"))
        image = container.get("image")
        csec = container.get("securityContext", {}) if isinstance(container.get("securityContext"), dict) else {}
        loc = _find_line(lines, f"name: {cname}") or _find_line(lines, str(image or "containers:")) or (1, lines[0] if lines else cname)

        if isinstance(image, str) and image and not _SHA256_DIGEST_RE.search(image):
            img_loc = _find_line(lines, image) or loc
            if _record_file(
                workspace, findings, rule_id="SEC-036", category="security", severity="low",
                file_path=rel, line=img_loc[0], snippet=img_loc[1],
                description=f"Kubernetes container '{cname}' uses image '{image}' without an immutable @sha256 digest.",
                evidence="Mutable image tags can be overwritten upstream (tag-hijacking risk).",
                recommendation="Pin the image reference to an immutable sha256 digest.",
            ):
                found += 1
                recorded.append(f"SEC-036 ({rel}:{img_loc[0]})")

        gaps: list[str] = []
        if not (pod_non_root or csec.get("runAsNonRoot") is True):
            gaps.append("runAsNonRoot: true")
        if csec.get("readOnlyRootFilesystem") is not True:
            gaps.append("readOnlyRootFilesystem: true")
        caps = csec.get("capabilities", {})
        dropped = caps.get("drop", []) if isinstance(caps, dict) else []
        if not isinstance(dropped, list) or "ALL" not in {str(c).upper() for c in dropped}:
            gaps.append("capabilities.drop: [ALL]")
        if gaps and _record_file(
            workspace, findings, rule_id="SEC-032", category="security", severity="medium",
            file_path=rel, line=loc[0], snippet=loc[1],
            description=f"Kubernetes container '{cname}' is missing hardening controls: {', '.join(gaps)}.",
            evidence="Workload securityContext omits baseline container isolation settings.",
            recommendation=f"Set {', '.join(gaps)} under securityContext.",
        ):
            found += 1
            recorded.append(f"SEC-032 ({rel}:{loc[0]})")

        resources = container.get("resources", {})
        limits = resources.get("limits") if isinstance(resources, dict) else None
        if (
            (not isinstance(limits, dict) or not (limits.get("cpu") or limits.get("memory")))
            and _record_file(
                workspace, findings, rule_id="CFG-003", category="configuration", severity="low",
                file_path=rel, line=loc[0], snippet=loc[1],
                description=f"Kubernetes container '{cname}' does not define CPU/memory resource limits.",
                evidence="Missing resources.limits allows unbounded resource consumption (noisy-neighbor DoS).",
                recommendation="Add explicit resources.limits.cpu and resources.limits.memory.",
            )
        ):
            found += 1
            recorded.append(f"CFG-003 ({rel}:{loc[0]})")
    return found


def _check_gitops_doc(
    workspace: Any,
    findings: FindingStore,
    rel: str,
    lines: list[str],
    doc: dict[str, Any],
    recorded: list[str],
) -> int:
    found = 0
    api = str(doc.get("apiVersion", ""))
    kind = str(doc.get("kind", ""))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return 0

    if "argoproj.io" in api and kind in {"Application", "AppProject"}:
        source = spec.get("source", {})
        repo_url = source.get("repoURL", "") if isinstance(source, dict) else ""
        if isinstance(repo_url, str) and repo_url.startswith("http://"):
            loc = _find_line(lines, repo_url)
            if loc and _record_file(
                workspace, findings, rule_id="SEC-034", category="security", severity="high",
                file_path=rel, line=loc[0], snippet=loc[1],
                description=f"Argo CD {kind} uses insecure plaintext HTTP repoURL '{repo_url}'.",
                evidence="Plaintext HTTP allows MITM tampering with deployed Kubernetes manifests.",
                recommendation="Switch repoURL to HTTPS or SSH with verified host keys.",
            ):
                found += 1
                recorded.append(f"SEC-034 ({rel}:{loc[0]})")

        dest = spec.get("destination", {})
        if isinstance(dest, dict) and dest.get("namespace") == "*":
            loc = _find_line(lines, "namespace:")
            if loc and _record_file(
                workspace, findings, rule_id="SEC-034", category="security", severity="high",
                file_path=rel, line=loc[0], snippet=loc[1],
                description=f"Argo CD {kind} allows wildcard destination namespace '*'.",
                evidence="Unrestricted namespace destination permits deploying into privileged system namespaces.",
                recommendation="Restrict destination.namespace to explicit application namespaces.",
            ):
                found += 1
                recorded.append(f"SEC-034 ({rel}:{loc[0]})")

        whitelist = spec.get("clusterResourceWhitelist", [])
        if isinstance(whitelist, list) and any(
            isinstance(item, dict) and (item.get("group") == "*" or item.get("kind") == "*")
            for item in whitelist
        ):
            loc = _find_line(lines, "clusterResourceWhitelist")
            if loc and _record_file(
                workspace, findings, rule_id="SEC-034", category="security", severity="high",
                file_path=rel, line=loc[0], snippet=loc[1],
                description="Argo CD AppProject grants wildcard clusterResourceWhitelist ('*').",
                evidence="Wildcard cluster-scoped resource allowance breaks tenant isolation.",
                recommendation="Enumerate only the specific cluster resource groups and kinds required.",
            ):
                found += 1
                recorded.append(f"SEC-034 ({rel}:{loc[0]})")

    if "toolkit.fluxcd.io" in api and kind in {"GitRepository", "HelmRepository"}:
        url = spec.get("url", "")
        if isinstance(url, str) and url.startswith("http://"):
            loc = _find_line(lines, url)
            if loc and _record_file(
                workspace, findings, rule_id="SEC-034", category="security", severity="high",
                file_path=rel, line=loc[0], snippet=loc[1],
                description=f"Flux {kind} pulls manifests from insecure plaintext HTTP URL '{url}'.",
                evidence="Unencrypted GitOps source allows supply-chain tampering in transit.",
                recommendation="Use HTTPS or SSH and verify repository signatures where supported.",
            ):
                found += 1
                recorded.append(f"SEC-034 ({rel}:{loc[0]})")
    return found


def _check_helm_values(
    workspace: Any,
    findings: FindingStore,
    rel: str,
    lines: list[str],
    doc: dict[str, Any],
    recorded: list[str],
) -> int:
    found = 0
    raw_json = json.dumps(doc, default=str)
    if re.search(r'"privileged"\s*:\s*true', raw_json, re.IGNORECASE):
        loc = _find_line(lines, "privileged")
        if loc and _record_file(
            workspace, findings, rule_id="SEC-033", category="security", severity="medium",
            file_path=rel, line=loc[0], snippet=loc[1],
            description="Helm values default enables privileged containers.",
            evidence="Chart values configure privileged: true by default.",
            recommendation="Default privileged to false and require explicit hardened overrides.",
        ):
            found += 1
            recorded.append(f"SEC-033 ({rel}:{loc[0]})")
    if re.search(r'"runAsUser"\s*:\s*0\b', raw_json):
        loc = _find_line(lines, "runAsUser")
        if loc and _record_file(
            workspace, findings, rule_id="SEC-033", category="security", severity="medium",
            file_path=rel, line=loc[0], snippet=loc[1],
            description="Helm values default sets runAsUser: 0 (root).",
            evidence="Running chart workloads as UID 0 increases container breakout impact.",
            recommendation="Default to a non-root UID and set runAsNonRoot: true.",
        ):
            found += 1
            recorded.append(f"SEC-033 ({rel}:{loc[0]})")
    svc = doc.get("service")
    if isinstance(svc, dict) and str(svc.get("type", "")).lower() == "nodeport":
        loc = _find_line(lines, "NodePort") or _find_line(lines, "nodeport")
        if loc and _record_file(
            workspace, findings, rule_id="SEC-033", category="security", severity="medium",
            file_path=rel, line=loc[0], snippet=loc[1],
            description="Helm values expose service with type 'NodePort' by default.",
            evidence="NodePort opens ports across every cluster node interface.",
            recommendation="Default service.type to ClusterIP and expose via Ingress or Gateway.",
        ):
            found += 1
            recorded.append(f"SEC-033 ({rel}:{loc[0]})")
    return found


def _check_cloudformation(
    workspace: Any,
    findings: FindingStore,
    rel: str,
    text: str,
    lines: list[str],
    recorded: list[str],
) -> int:
    found = 0
    if "AWSTemplateFormatVersion" not in text:
        return 0
    try:
        data = json.loads(text) if rel.endswith(".json") else yaml.load(text, Loader=_CfnSafeLoader)
    except (json.JSONDecodeError, yaml.YAMLError):
        return 0
    if not isinstance(data, dict):
        return 0
    resources = data.get("Resources", {})
    if not isinstance(resources, dict):
        return 0

    for res_name, res in resources.items():
        if not isinstance(res, dict):
            continue
        res_type = str(res.get("Type", ""))
        props = res.get("Properties", {})
        if not isinstance(props, dict):
            continue

        if res_type in {"AWS::IAM::Policy", "AWS::IAM::Role", "AWS::IAM::ManagedPolicy"}:
            blob = json.dumps(props, default=str)
            if re.search(r'"Action"\s*:\s*(?:\[\s*)?"\*"', blob) and re.search(r'"Resource"\s*:\s*(?:\[\s*)?"\*"', blob):
                loc = _find_line(lines, res_name) or (1, lines[0] if lines else res_name)
                if _record_file(
                    workspace, findings, rule_id="SEC-035", category="security", severity="high",
                    file_path=rel, line=loc[0], snippet=loc[1],
                    description=f"CloudFormation IAM resource '{res_name}' grants wildcard Action '*' on Resource '*'.",
                    evidence="Over-privileged IAM policy permits unrestricted AWS account actions.",
                    recommendation="Scope IAM Action and Resource lists to least privilege.",
                ):
                    found += 1
                    recorded.append(f"SEC-035 ({rel}:{loc[0]})")
        elif res_type == "AWS::S3::Bucket" and str(props.get("AccessControl", "")) in {"PublicRead", "PublicReadWrite"}:
            loc = _find_line(lines, str(props["AccessControl"])) or (1, lines[0] if lines else res_name)
            if _record_file(
                workspace, findings, rule_id="SEC-035", category="security", severity="high",
                file_path=rel, line=loc[0], snippet=loc[1],
                description=f"CloudFormation S3 bucket '{res_name}' uses public AccessControl '{props['AccessControl']}'.",
                evidence="Public S3 ACL exposes bucket contents to the internet.",
                recommendation="Set AccessControl to Private and enable PublicAccessBlockConfiguration.",
            ):
                found += 1
                recorded.append(f"SEC-035 ({rel}:{loc[0]})")
        elif res_type == "AWS::EC2::SecurityGroup":
            ingress = props.get("SecurityGroupIngress", [])
            for rule in ingress if isinstance(ingress, list) else []:
                if not isinstance(rule, dict):
                    continue
                if rule.get("CidrIp") != "0.0.0.0/0":
                    continue
                p_from, p_to = rule.get("FromPort"), rule.get("ToPort")
                if any(
                    isinstance(p_from, int) and isinstance(p_to, int) and p_from <= p <= p_to
                    for p in _CFN_SENSITIVE_PORTS
                ):
                    loc = _find_line(lines, "0.0.0.0/0") or (1, lines[0] if lines else res_name)
                    if _record_file(
                        workspace, findings, rule_id="SEC-035", category="security", severity="high",
                        file_path=rel, line=loc[0], snippet=loc[1],
                        description=f"CloudFormation SecurityGroup '{res_name}' exposes sensitive port(s) to 0.0.0.0/0.",
                        evidence="Ingress rule opens admin or database port range to the public internet.",
                        recommendation="Restrict CidrIp to trusted corporate/VPN CIDR blocks.",
                    ):
                        found += 1
                        recorded.append(f"SEC-035 ({rel}:{loc[0]})")
        elif res_type in {"AWS::RDS::DBInstance", "AWS::EC2::Volume"}:
            if props.get("StorageEncrypted") is False or props.get("Encrypted") is False:
                loc = _find_line(lines, "false") or (1, lines[0] if lines else res_name)
                if _record_file(
                    workspace, findings, rule_id="SEC-035", category="security", severity="high",
                    file_path=rel, line=loc[0], snippet=loc[1],
                    description=f"CloudFormation resource '{res_name}' disables encryption at rest.",
                    evidence="StorageEncrypted/Encrypted is explicitly set to false.",
                    recommendation="Enable encryption at rest with a KMS key.",
                ):
                    found += 1
                    recorded.append(f"SEC-035 ({rel}:{loc[0]})")
    return found


class _CfnSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that accepts CloudFormation intrinsic tags (!Ref, !Sub, etc.)."""


def _cfn_unknown_tag(loader: yaml.SafeLoader, _tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return None


_CfnSafeLoader.add_multi_constructor("!", _cfn_unknown_tag)


def _check_compose_digests(
    workspace: Any,
    findings: FindingStore,
    rel: str,
    lines: list[str],
    doc: dict[str, Any],
    recorded: list[str],
) -> int:
    found = 0
    services = doc.get("services", {})
    if not isinstance(services, dict):
        return 0
    for svc_name, svc in services.items():
        if not isinstance(svc, dict) or "build" in svc:
            continue
        image = svc.get("image")
        if isinstance(image, str) and image and not _SHA256_DIGEST_RE.search(image):
            loc = _find_line(lines, image) or (1, lines[0] if lines else svc_name)
            if _record_file(
                workspace, findings, rule_id="SEC-036", category="security", severity="low",
                file_path=rel, line=loc[0], snippet=loc[1],
                description=f"Compose service '{svc_name}' uses image '{image}' without an immutable @sha256 digest.",
                evidence="Remote container image tag is mutable and not digest-pinned.",
                recommendation="Pin the image reference to an immutable sha256 digest.",
            ):
                found += 1
                recorded.append(f"SEC-036 ({rel}:{loc[0]})")
    return found


def scan_cloud_iac_deep(
    workspace: Any,
    findings: FindingStore,
    paths: list[str],
    recorded: list[str],
) -> StageResult:
    """Deep Kubernetes, Helm, GitOps (Argo CD/Flux), CloudFormation, and image-digest checks."""
    started = time.monotonic()
    checked = 0
    found = 0
    malformed: list[str] = []

    for rel in paths:
        if rel.startswith(".github/"):
            continue
        name = Path(rel).name.casefold()
        suffix = Path(name).suffix
        if suffix not in {".yml", ".yaml", ".json"}:
            continue
        text = _read_text(workspace, rel)
        if text is None:
            continue
        lines = text.splitlines()

        if "AWSTemplateFormatVersion" in text:
            checked += 1
            found += _check_cloudformation(workspace, findings, rel, text, lines, recorded)
            continue

        if suffix not in {".yml", ".yaml"}:
            continue

        is_compose = "compose" in name
        is_helm_values = name == "values.yaml" or name.startswith("values-") or name.endswith(".values.yaml")
        is_k8s_or_gitops = "apiVersion:" in text and "kind:" in text
        if not (is_compose or is_helm_values or is_k8s_or_gitops):
            continue

        docs = _yaml_documents(text)
        if not docs:
            continue
        checked += 1
        for doc in docs:
            if (
                is_k8s_or_gitops
                and str(doc.get("kind", "")) in _K8S_WORKLOAD_KINDS
                and _pod_spec_from_workload(doc) is None
            ):
                malformed.append(rel)
                continue
            if is_compose:
                found += _check_compose_digests(workspace, findings, rel, lines, doc, recorded)
            if is_helm_values:
                found += _check_helm_values(workspace, findings, rel, lines, doc, recorded)
            if is_k8s_or_gitops:
                found += _check_k8s_doc(workspace, findings, rel, lines, doc, recorded)
                found += _check_gitops_doc(workspace, findings, rel, lines, doc, recorded)

    return StageResult(
        "cloud_iac_deep",
        "error" if malformed else ("findings" if found else "passed"),
        int((time.monotonic() - started) * 1000),
        checked,
        found,
        f"Malformed workload spec in {len(set(malformed))} file(s)." if malformed else "",
    )
