"""Outer harness: orchestration, context budgets, tool ACL, verify/correct loop.

Nested harness model: the outer harness sequences Agent 1 (intake), Agent 2
(analysis) and Agent 3 (reporting); each agent talks to capabilities only through
the MCP server and only with its policy allow-list.
"""
import json
import os
import threading
import time

from harness.agents.agent1_intake import IntakeAgent
from harness.agents.agent2_analysis import AnalysisAgent
from harness.agents.agent3_reporting import ReportingAgent
from harness.fallback import rule_analyser
from mcp.client import MCPClient, MCPError, MCPToolError, MCPTimeout
from providers.adapters import PROVIDER_MAP, LocalAdapter, get_adapter, probe_local_endpoint
from providers.base import AuthError, ProviderError, RateLimitError

MODE_ORDER = {"procedural": 0, "system": 1, "code": 2}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class HarnessError(Exception):
    pass


class OuterHarness(object):
    def __init__(self, data_dir, custodian, audit, checklists_dir=None, policy_path=None, progress=None):
        self.root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.data_dir = os.path.abspath(data_dir)
        self.checklists_dir = os.path.abspath(checklists_dir or os.path.join(self.root_dir, "checklists"))
        self.custodian = custodian
        self.audit_log = audit
        self._progress = progress
        self._lock = threading.RLock()
        self.policy = self._load_policy(policy_path)
        glob = self.policy.get("global", {})
        self.max_retries = int(glob.get("max_retries", 2))
        self.max_steps_per_agent = int(glob.get("max_steps_per_agent", 600))
        self.context_token_budget = int(glob.get("context_token_budget", 32000))
        self.mcp = None
        self._step_counts = {}
        self._reset_state()

    def _load_policy(self, policy_path):
        path = policy_path or os.path.join(self.root_dir, "harness", "policy.json")
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return {"global": {"max_retries": 2, "max_steps_per_agent": 600, "context_token_budget": 32000},
                    "agents": {}}

    def _reset_state(self):
        self.findings = None
        self.analysis_done = False
        self.lenses = []
        self.questions = []
        self.oversight = []
        self.cascade_level = 3
        self.provider_label = None
        self.notes = []
        self.review_title = None
        self.manifest = None
        self.current_report = None

    # -- plumbing ----------------------------------------------------------
    def emit(self, stage, state, detail=""):
        if self._progress:
            try:
                self._progress({"stage": stage, "state": state, "detail": detail})
            except Exception:
                pass

    def audit(self, stage, actor, action, detail=None, outcome="ok"):
        try:
            return self.audit_log.append(stage, actor, action, detail or {}, outcome)
        except Exception:
            return None

    def start(self):
        with self._lock:
            if self.mcp is None:
                self.mcp = MCPClient(self.data_dir, self.checklists_dir)
                info = self.mcp.initialize() or {}
                self.audit("harness", "harness", "mcp_started", {
                    "server": (info.get("serverInfo") or {}),
                    "protocol": info.get("protocolVersion"),
                })
            return self.mcp

    def close(self):
        if self.mcp is not None:
            try:
                self.mcp.close()
            except Exception:
                pass
            self.mcp = None

    def declare_root(self, path):
        self.start()
        return self.mcp.declare_root(path)

    def _allowed(self, actor, tool, args):
        if actor == "harness":
            return True
        spec = (self.policy.get("agents", {}).get(actor, {}) or {}).get("tools", [])
        if tool == "evidence_store":
            if "evidence_store" in spec:
                return True
            if "evidence_store.read" in spec and (args or {}).get("op") in ("get", "list"):
                return True
            return False
        return tool in spec

    def _reset_steps(self, actor):
        self._step_counts[actor] = 0

    def call_tool(self, actor, tool, args, timeout=180):
        args = args or {}
        if not self._allowed(actor, tool, args):
            self.audit("harness", "harness", "tool_acl", {"agent": actor, "tool": tool, "allowed": False}, outcome="denied")
            raise HarnessError("Tool ACL denied: agent '%s' may not call '%s'" % (actor, tool))
        used = self._step_counts.get(actor, 0) + 1
        if used > self.max_steps_per_agent:
            self.audit("harness", "harness", "step_budget", {"agent": actor, "max": self.max_steps_per_agent}, outcome="denied")
            raise HarnessError("Step budget exceeded for agent '%s'" % actor)
        self._step_counts[actor] = used
        self.audit("harness", "harness", "tool_acl", {"agent": actor, "tool": tool, "allowed": True})
        try:
            result = self.mcp.call_tool(tool, args, timeout=timeout)
        except (MCPToolError, MCPTimeout, MCPError) as exc:
            self.audit("harness", actor, "tool_call", {"tool": tool, "error": str(exc)[:160]}, outcome="error")
            raise HarnessError(str(exc))
        self.audit("harness", actor, "tool_call", {"tool": tool}, outcome="ok")
        return result

    def evidence_all(self):
        self.start()
        try:
            result = self.mcp.call_tool("evidence_store", {"op": "list", "full": True}, timeout=60)
        except MCPError as exc:
            raise HarnessError("Could not read evidence store: %s" % exc)
        return result.get("evidence") or []

    # -- agent 1: intake ---------------------------------------------------
    def intake(self, sources):
        with self._lock:
            self.start()
            if not isinstance(sources, list) or not sources:
                raise HarnessError("No sources supplied")
            self._reset_steps("intake")
            self.emit("intake", "run", "Agent 1 · Intake & Evidence started")
            self.audit("intake", "harness", "intake_start", {"sources": len(sources)})
            agent = IntakeAgent(self)
            manifest = agent.run(sources)
            self.manifest = manifest
            ok_count = sum(1 for s in manifest.get("sources", []) if s.get("status") == "ok")
            skipped = len(manifest.get("sources", [])) - ok_count
            detail = "%d/%d sources ingested · %d evidence chunks" % (
                ok_count, len(manifest.get("sources", [])), manifest.get("total_evidence", 0))
            self.emit("intake", "done" if ok_count else "error", detail)
            self.audit("intake", "harness", "intake_complete", {
                "ingested": ok_count, "skipped": skipped, "evidence": manifest.get("total_evidence", 0),
            }, outcome="ok" if ok_count else "error")
            return manifest

    # -- agent 2: analysis -------------------------------------------------
    def _adapter_chain(self):
        chain = []
        custodian = self.custodian
        if custodian.mode == "key" and custodian.key_held():
            chain.append((1, ("hosted", custodian.provider, custodian.get_key())))
        elif custodian.mode == "local" and custodian.local_endpoint:
            chain.append((2, ("local", custodian.local_endpoint, custodian.local_model)))
        return chain

    def _make_adapter(self, spec):
        kind = spec[0]
        try:
            if kind == "hosted":
                return get_adapter(spec[1], key=spec[2])
            if kind == "local":
                return LocalAdapter(spec[1], spec[2])
        except Exception as exc:
            self.audit("analyse", "harness", "adapter_error", {"kind": kind, "error": str(exc)[:140]}, outcome="error")
            return None
        return None

    def _spec_label(self, spec):
        if spec[0] == "hosted":
            meta = PROVIDER_MAP.get(spec[1])
            return meta["label"] if meta else spec[1]
        return "Local endpoint"

    def _finalize_findings(self, raw_findings, evidence):
        evidence_ids = {rec["id"] for rec in evidence if rec.get("id")}
        seen = set()
        cleaned = []
        for finding in raw_findings:
            if not isinstance(finding, dict):
                continue
            cited = [e for e in (finding.get("evidence") or []) if e in evidence_ids]
            if not cited:
                continue  # cite-or-silence: drop findings without valid evidence
            item = dict(finding)
            item["evidence"] = list(dict.fromkeys(cited))
            mode = str(item.get("mode") or "procedural").lower()
            item["mode"] = mode if mode in MODE_ORDER else "procedural"
            severity = str(item.get("severity") or "medium").lower()
            item["severity"] = severity if severity in SEVERITY_RANK else "medium"
            confidence = str(item.get("confidence") or "low").lower()
            item["confidence"] = confidence if confidence in ("high", "medium", "low") else "low"
            item["control_ref"] = str(item.get("control_ref") or "").upper()
            item["title"] = str(item.get("title") or "Untitled finding").strip()[:180]
            item["source"] = item.get("source") if item.get("source") in ("model", "rule") else "rule"
            item["rationale"] = str(item.get("rationale") or "").strip()[:1200]
            item["remediation"] = str(item.get("remediation") or "").strip()[:800]
            key = (item["mode"], item["control_ref"], item["title"], item.get("location"), tuple(item["evidence"]))
            if key in seen:
                continue
            seen.add(key)
            cleaned.append(item)
        cleaned.sort(key=lambda f: (
            MODE_ORDER.get(f["mode"], 9),
            -SEVERITY_RANK.get(f["severity"], 0),
            f["control_ref"],
            f["title"],
            f.get("location") or "",
        ))
        result = []
        for idx, item in enumerate(cleaned, start=1):
            out = {
                "id": "F-%04d" % idx,
                "mode": item["mode"],
                "control_ref": item["control_ref"],
                "title": item["title"],
                "severity": item["severity"],
                "confidence": item["confidence"],
                "evidence": item["evidence"][:6],
                "rationale": item["rationale"],
                "remediation": item["remediation"],
                "source": item["source"],
            }
            if item.get("location"):
                out["location"] = str(item["location"])[:200]
            result.append(out)
        return result

    def analyze(self, questions, modes, oversight=None, title=None):
        with self._lock:
            self.start()
            questions = [str(q).strip() for q in (questions or []) if str(q).strip()]
            requested = [str(m).strip().lower() for m in (modes or []) if str(m).strip()]
            modes = [m for m in ("procedural", "system", "code") if m in set(requested)]
            if not modes:
                raise HarnessError("Select at least one lens: procedural, system or code.")
            if title:
                self.review_title = str(title)[:200]
            evidence = self.evidence_all()
            if not evidence:
                raise HarnessError("No evidence has been ingested. Add sources and run intake first.")
            self._reset_steps("analysis")
            self.emit("analysis", "run", "Agent 2 · Analysis started (%s)" % ", ".join(modes))
            self.audit("analyse", "harness", "analyze_start", {
                "lenses": modes, "questions": len(questions), "oversight": list(oversight or []),
                "custodian_tier": self.custodian.tier,
            })

            agent = AnalysisAgent(self)
            chain = self._adapter_chain()
            all_findings = []
            used_pairs = []
            notes = []

            for mode in modes:
                self.emit("analysis", "run", "Agent 2 · %s pass" % mode)
                checklist = self.call_tool("analysis", "checklist", {"mode": mode})
                attempt_chain = list(chain)
                retries = {}
                done = None
                while attempt_chain:
                    level, spec = attempt_chain[0]
                    adapter = self._make_adapter(spec)
                    if adapter is None:
                        attempt_chain.pop(0)
                        continue
                    label = self._spec_label(spec)
                    try:
                        lens_findings, agent_notes = agent.run(mode, questions, checklist, evidence, adapter, level, oversight)
                        if lens_findings is None:
                            # Model responded but could not satisfy the verifier → rule-based for this lens.
                            notes.extend(agent_notes)
                            self.audit("analyse", "agent2", "fallback_rule", {
                                "mode": mode, "reason": "model verification exhausted",
                            }, outcome="ok")
                            rule_findings = rule_analyser.analyse(mode, questions, checklist, evidence)
                            done = (rule_findings, 3, None)
                            break
                        if agent_notes:
                            notes.extend(agent_notes)
                        done = (lens_findings, level, label)
                        break
                    except ProviderError as exc:
                        kind = type(exc).__name__
                        key = (mode, level, kind)
                        retries[key] = retries.get(key, 0) + 1
                        allowed = 1 if isinstance(exc, RateLimitError) else self.max_retries
                        message = str(exc)[:160]
                        will_retry = retries[key] <= allowed and not isinstance(exc, AuthError)
                        self.audit("analyse", "agent2", "provider_error", {
                            "mode": mode, "level": level, "error": "%s: %s" % (kind, message),
                        }, outcome="retry" if will_retry else "failed")
                        if will_retry:
                            notes.append("%s failed (%s); retrying (%d/%d)." % (label, message, retries[key], allowed))
                            if isinstance(exc, RateLimitError):
                                time.sleep(1.0)
                            continue
                        notes.append("%s unavailable at cascade level %d (%s); degrading." % (label, level, message))
                        attempt_chain.pop(0)
                        if level == 1 and not any(lv == 2 for lv, _ in attempt_chain):
                            endpoint, model = probe_local_endpoint()
                            if endpoint:
                                attempt_chain.append((2, ("local", endpoint, model)))
                                notes.append("Local keyless endpoint detected at %s; trying cascade level 2." % endpoint)
                        # Persist the degradation for subsequent lenses.
                        if (level, spec) in chain:
                            chain.remove((level, spec))
                        if any(lv == 2 for lv, _ in attempt_chain):
                            local_item = next(item for item in attempt_chain if item[0] == 2)
                            if local_item not in chain and not any(lv == 2 for lv, _ in chain):
                                chain.append(local_item)
                if done is None:
                    self.audit("analyse", "agent2", "fallback_rule", {
                        "mode": mode, "reason": "no model adapter available",
                    }, outcome="ok")
                    rule_findings = rule_analyser.analyse(mode, questions, checklist, evidence)
                    done = (rule_findings, 3, None)
                    notes.append("Cascade level 3 (deterministic rule analyser) used for the %s lens." % mode)

                lens_findings, level_used, label_used = done
                used_pairs.append((level_used, label_used))
                for finding in lens_findings:
                    finding["mode"] = mode
                all_findings.extend(lens_findings)
                self.audit("analyse", "agent2", "lens_complete", {
                    "mode": mode, "level": level_used, "findings": len(lens_findings),
                })
                self.emit("analysis", "run", "Agent 2 · %s — %d findings (level %d)" % (mode, len(lens_findings), level_used))

            findings = self._finalize_findings(all_findings, evidence)
            levels = [lv for lv, _ in used_pairs] or [3]
            self.findings = findings
            self.analysis_done = True
            self.lenses = modes
            self.questions = questions
            self.oversight = list(oversight or [])
            self.cascade_level = max(levels)
            if all(lv == 3 for lv in levels):
                self.provider_label = None
                if not any("Cascade level 3" in n for n in notes):
                    notes.append("Cascade level 3 (deterministic rule-based analyser) used for this run; no model reasoning was applied.")
            else:
                label = None
                for lv, lbl in used_pairs:
                    if lv < 3 and lbl:
                        label = lbl
                        break
                self.provider_label = label
            # de-duplicate notes preserving order
            deduped = []
            for note in notes:
                if note not in deduped:
                    deduped.append(note)
            self.notes = deduped
            self.audit("analyse", "harness", "analyze_complete", {
                "findings": len(findings), "cascade_level": self.cascade_level, "provider": self.provider_label,
            })
            self.emit("analysis", "done", "Agent 2 · %d findings · cascade level %d" % (len(findings), self.cascade_level))
            return {
                "findings": findings,
                "cascade_level": self.cascade_level,
                "provider": self.provider_label,
                "lenses": modes,
                "notes": self.notes,
            }

    # -- agent 3: report & export -------------------------------------------
    def build_report(self, title=None, template="default"):
        with self._lock:
            self.start()
            if not self.analysis_done:
                raise HarnessError("No analysis has run yet. Run analysis before composing the report.")
            if title and str(title).strip():
                self.review_title = str(title).strip()[:200]
            self._reset_steps("reporting")
            self.emit("report", "run", "Agent 3 · Reporting started")
            agent = ReportingAgent(self)
            meta = {
                "title": self.review_title or "Untitled security review",
                "cascade_level": self.cascade_level,
                "provider": self.provider_label,
                "notes": list(self.notes),
                "oversight": list(self.oversight),
                "questions": list(self.questions),
            }
            try:
                result = agent.build(self.findings or [], self.questions, self.lenses, meta)
            except HarnessError:
                raise
            except Exception as exc:
                self.emit("report", "error", "Report build failed: %s" % str(exc)[:120])
                self.audit("report", "agent3", "report_build", {"error": str(exc)[:160]}, outcome="error")
                raise HarnessError("Report build failed: %s" % exc)
            self.current_report = result
            self.emit("report", "done", "Report v%d composed · %d findings" % (result["version"], len(self.findings or [])))
            self.audit("report", "harness", "report_complete", {
                "version": result["version"], "findings": len(self.findings or []),
            })
            return result

    def export(self, html, fmt, engine="auto", name="report", report_version=None):
        with self._lock:
            self.start()
            self._reset_steps("reporting")
            self.emit("export", "run", "Export · %s (engine: %s)" % (str(fmt).upper(), engine))
            agent = ReportingAgent(self)
            try:
                result = agent.export(html, fmt, engine, name, report_version=report_version)
            except Exception as exc:
                self.emit("export", "error", "Export failed: %s" % str(exc)[:120])
                self.audit("export", "agent3", "export_%s" % fmt, {
                    "format": fmt, "engine_requested": engine, "error": str(exc)[:160],
                }, outcome="error")
                raise HarnessError("Export failed: %s" % exc)
            self.audit("export", "agent3", "export_%s" % fmt, {
                "format": fmt,
                "engine_requested": engine,
                "engine_used": result.get("engine_used"),
                "fell_back": result.get("fell_back"),
                "filename": result.get("filename"),
            })
            detail = "%s · engine %s%s" % (
                result.get("filename"), result.get("engine_used"),
                " (fell back)" if result.get("fell_back") else "")
            self.emit("export", "done", detail)
            return result

    def report_versions(self):
        return ReportingAgent(self).list_versions()

    def read_report(self, version):
        return ReportingAgent(self).read_version(version)

    # -- reset ---------------------------------------------------------------
    def reset(self):
        with self._lock:
            if self.mcp is not None:
                try:
                    self.mcp.reset()
                except Exception:
                    pass
            self._step_counts = {}
            self._reset_state()
