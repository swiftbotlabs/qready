"""Render a report dict as terminal text, Markdown or SARIF 2.1.0."""
import json
import os
import re
import sys
import textwrap

SEV_COLOR = {"critical": "1;37;41", "high": "1;31", "medium": "1;33", "low": "36", "info": "2", "ok": "32"}
VERDICT_COLOR = {"TREAT AS INSECURE (BN254)": "1;37;41", "QUANTUM-EXPOSED": "1;31", "NEEDS A PLAN": "1;33",
                 "LOW EXPOSURE": "1;32"}


def _c(code, s, color):
    return "\033[%sm%s\033[0m" % (code, s) if color else s


def text(rep, color=None, width=92):
    if color is None:
        color = (sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))) and not os.environ.get("NO_COLOR")
    w = lambda s, ind="    ": textwrap.fill(s, width, initial_indent=ind, subsequent_indent=ind)
    m = rep["meta"]
    st = m.get("security_txt") or {}
    title = rep["target"] + ("  (%s)" % st["name"] if st.get("name") else "")
    out = [_c("1", "qready %s  ·  %s" % (rep["version"], title), color)]
    if rep["kind"] == "program":
        out.append("  loader: %s · SBPF %s · %s bytes · upgrade authority: %s" % (
            m["loader"], m["sbpf_version"], f"{m['elf_bytes']:,}", m["upgrade_authority"] or "none"))
    elif rep["kind"] == "file":
        out.append("  SBPF %s · %s bytes" % (m["sbpf_version"], f"{m['elf_bytes']:,}"))
    else:
        out.append("  source scan · %d code files · %d Cargo.lock" % (m["files_scanned"], m["cargo_locks"]))
    v = rep["verdict"]
    out.append("")
    out.append("  " + _c(VERDICT_COLOR[v["label"]], " %s " % v["label"], color) + "  " + v["text"])
    out.append(w("Each finding is split three ways: the cryptographic dependency in the code, whether it was "
                 "observed to run (default: not observed), and the security risk (exploitability not assessed).",
                 "  "))
    out.append("")
    for f in rep["findings"]:
        sev = _c(SEV_COLOR[f["severity"]], f["severity"].upper().ljust(8), color)
        out.append("  %s %s  %s" % (sev, f["title"], _c("2", "[%s · %s]" % (f["id"], f["threat"]), color)))
        dep, risk = f["dependency"], f["security_risk"]
        out.append(_c("1", "      Dependency — what the code contains:", color))
        for e in dep["evidence"]:
            out.append(_c("2", "      · " + e, color))
        if f.get("source"):
            out.append(_c("2", "      source: " + f["source"], color))
        if f["severity"] != "ok":
            out.append(_c("1", "      Runtime usage:", color))
            out.append(w(f["runtime_usage"], "      "))
            out.append(_c("1", "      Security risk:", color))
            out.append(w(risk["why"], "      "))
            out.append(w("Exploitability: not assessed (we did not test whether this can be exploited).", "      "))
            for mg in risk["migration"]:
                out.append(w(("→ " + mg["text"]) + ((" " + mg["url"]) if mg["url"] else ""), "      "))
        out.append("")
    nc = rep.get("not_confirmed") or []
    if nc:
        out.append("  " + _c("1", "Not confirmed", color))
        for item in nc:
            out.append(w("· " + item, "    "))
        out.append("")
    return "\n".join(out)


def markdown(rep):
    m, v = rep["meta"], rep["verdict"]
    L = ["# Quantum readiness report: `%s`" % rep["target"], "",
         "**Verdict: %s.** %s" % (v["label"], v["text"]), "",
         "Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to "
         "run (default: not observed), and the security risk (exploitability not assessed).", "",
         "| | |", "|---|---|"]
    for k, val in m.items():
        if isinstance(val, dict):
            val = "; ".join("%s: %s" % (a, b) for a, b in val.items())
        if isinstance(val, list):
            val = ", ".join("`%s`" % x for x in val) or "none"
        L.append("| %s | %s |" % (k.replace("_", " "), val if val not in (None, "") else "none"))
    L += ["| scanned | %s (qready %s) |" % (rep["scanned_at"], rep["version"]), ""]
    if not rep["findings"]:
        L.append("No findings.")
    for f in rep["findings"]:
        dep, risk = f["dependency"], f["security_risk"]
        L += ["## %s: %s" % (f["severity"].upper(), f["title"]), "",
              "`%s` · threat: %s · confidence: %s" % (f["id"], f["threat"], f["confidence"]), "",
              "**Dependency — what the code contains**", ""] + \
             ["- `%s`" % e.replace("`", "'") for e in dep["evidence"]] + [""]
        if f.get("source"):
            L += ["*Source: %s*" % f["source"], ""]
        if f["severity"] != "ok":
            L += ["**Runtime usage.** " + f["runtime_usage"], "",
                  "**Security risk.** " + risk["why"], "",
                  "Exploitability: not assessed (we did not test whether this can be exploited).", "",
                  "**Migration path**", ""]
            for mg in risk["migration"]:
                L.append("- [%s](%s)" % (mg["text"], mg["url"]) if mg["url"] else "- " + mg["text"])
            L.append("")
    nc = rep.get("not_confirmed") or []
    if nc:
        L += ["## Not confirmed", "", "What this scan did **not** verify:", ""]
        L += ["- %s" % item for item in nc] + [""]
    noun = "source" if rep["kind"] == "source" else "bytecode"
    scanned = "a source tree" if rep["kind"] == "source" else "deployed bytecode"
    L += ["---", "Read-only scan of %s. A call site in the %s shows a dependency; "
                 "it does not prove the code path is reachable. Check the evidence and the \"Not confirmed\" list "
                 "before acting." % (scanned, noun)]
    return "\n".join(L) + "\n"


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "ok": "none"}


def sarif(rep):
    rules, results = {}, []
    for f in rep["findings"]:
        if f["severity"] == "ok":
            continue
        dep, risk = f["dependency"], f["security_risk"]
        rules.setdefault(f["id"], {"id": f["id"], "shortDescription": {"text": f["title"]},
                                   "fullDescription": {"text": risk["why"]},
                                   "help": {"text": "\n".join(m["text"] + (" " + m["url"] if m["url"] else "")
                                                              for m in risk["migration"])},
                                   "properties": {"threat": f["threat"]}})
        locs = []
        for e in dep["evidence"]:
            mm = re.match(r"^(\S+?):(\d+)\s", e)
            if mm and f["category"] == "source":
                locs.append({"physicalLocation": {"artifactLocation": {"uri": mm.group(1)},
                                                  "region": {"startLine": int(mm.group(2))}}})
        if not locs:
            locs = [{"logicalLocations": [{"name": rep["target"], "kind": "module"}]}]
        props = {"dependency_evidence": dep["evidence"], "runtime_usage": f["runtime_usage"],
                 "security_risk": risk["why"], "exploitability": "not assessed"}
        if f.get("source"):
            props["source"] = f["source"]
        res = {"ruleId": f["id"], "level": SARIF_LEVEL[f["severity"]],
               "message": {"text": f["title"] + ". " + "; ".join(dep["evidence"][:3])},
               "locations": locs[:10], "properties": props}
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "qready", "version": rep["version"],
                                          "informationUri": "https://github.com/swiftbotlabs/qready",
                                          "rules": list(rules.values())}},
                      "properties": {"notConfirmed": rep.get("not_confirmed") or [],
                                     "provenance": rep["meta"].get("provenance")},
                      "results": results}]}


def write(rep, path):
    if path.endswith(".json"):
        data = json.dumps(rep, indent=2)
    elif path.endswith(".sarif"):
        data = json.dumps(sarif(rep), indent=2)
    elif path.endswith(".md"):
        data = markdown(rep)
    else:
        data = text(rep, color=False)
    with open(path, "w") as fh:
        fh.write(data)
