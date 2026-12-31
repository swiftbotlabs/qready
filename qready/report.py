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


def where_lines(f, rep=None):
    """Plain lines for the 'Where to change it' block of one finding (shared by text and Markdown)."""
    w = f.get("where_to_change") or {}
    out = []
    for b in w.get("bytecode", []):
        if b.get("precompile_id"):
            out.append("bytecode: the precompile's program id %s, found as %s; the code that compares an "
                       "instruction's program id with it is the check to change" % (b["precompile_id"], b["found"]))
            continue
        line = "bytecode: %s call at file offset %s" % (b["syscall"], b["offset"])
        if b.get("function"):
            line += ", inside the function at %s, %d call(s) below the entrypoint" % (b["function"], b["call_depth"])
        if b.get("reach") == "not reached":
            line += " (not reached from the entrypoint)"
        out.append(line)
    src = w.get("source")
    if src:
        tag = ("source matches the deployed bytecode" if src.get("matches_deployed")
               else "source NOT proven to match the deployed bytecode")
        tree = (rep or {}).get("meta", {}).get("source_tree", {}) if rep else {}
        where = tree.get("label") or ""
        if tree.get("program_crate"):
            where += " (program crate %s)" % tree["program_crate"]
        elif tree:
            where += (" (the program's own crate was not found: no crate in the source declares this id, so these "
                      "lines are from the whole repository)")
        if not src.get("sites") and not src.get("dependencies"):
            out.append("source (%s): no line in the program's own crates makes this call; it may come from a "
                       "dependency outside the repository" % tag)
        for st in src.get("sites", []):
            line = "source: %s:%d" % (st["file"], st["line"])
            if st.get("function"):
                line += " in fn %s" % st["function"]
            elif st.get("item"):
                line += " in %s" % st["item"]
            chain = [c["function"] for c in st.get("called_from", []) if c.get("function")]
            if chain:
                line += ", called from " + " <- ".join(chain) + " (callers matched by name)"
            if st.get("kind") == "check":
                line += " [point check]" if "CURVE" in f["id"] else " [reads another instruction of the transaction]"
            out.append(line)
            out.append("    %s" % st["code"])
            if st.get("import") and st["import"] not in st["code"]:
                out.append("    from: %s" % st["import"])
        if src.get("more_sites"):
            out.append("source: %d more place(s) in the code" % src["more_sites"])
        for d in src.get("dependencies", []):
            v = (" " + ", ".join(d["versions"])) if d.get("versions") else ""
            out.append("dependency: %s:%d declares %s%s%s" % (d["file"], d["line"], d["crate"], v,
                                                           " (Cargo.lock)" if v else ""))
        if src.get("sites") or src.get("dependencies"):
            out.append("(%s%s)" % (tag, ": " + where if where else ""))
    return out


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
        wl = where_lines(f, rep)
        if wl:
            out.append(_c("1", "      Where to change it:", color))
            for x in wl:
                out.append(("      · " + x) if not x.startswith("    ") else ("        " + x.strip()))
        if f["severity"] != "ok":
            out.append(_c("1", "      Runtime usage:", color))
            out.append(w(f["runtime_usage"], "      "))
            out.append(_c("1", "      Security risk:", color))
            out.append(w(risk["why"], "      "))
            out.append(w("Exploitability: not assessed (we did not test whether this can be exploited).", "      "))
            for mg in risk["migration"]:
                out.append(w(("→ " + mg["text"]) + ((" " + mg["url"]) if mg["url"] else ""), "      "))
            if f.get("consider"):
                out.append(_c("1", "      What to consider for the migration:", color))
                for i, c in enumerate(f["consider"], 1):
                    out.append(textwrap.fill(c, width, initial_indent="      %d. " % i, subsequent_indent="         "))
        out.append("")
    nc = rep.get("not_confirmed") or []
    if nc:
        out.append("  " + _c("1", "Not confirmed", color))
        for item in nc:
            out.append(w("· " + item, "    "))
        out.append("")
    return "\n".join(out)


ISSUES_URL = "https://github.com/swiftbotlabs/qready/issues"


def _first_sentence(s):
    return re.split(r"(?<=[.!?])\s+(?=[A-Z])", s.strip(), maxsplit=1)[0]


def brief_places(f):
    """(places, note) for one finding: where to change it in as few words as the evidence allows."""
    w = f.get("where_to_change") or {}
    src = w.get("source") or {}
    calls = [s for s in src.get("sites", []) if s.get("kind") != "check"] or src.get("sites", [])
    if calls:
        out = ["%s:%d" % (s["file"], s["line"]) + (" in %s" % s["function"] if s.get("function") else "") for s in calls]
        more = len(out) - 1 + (src.get("more_sites") or 0)
        note = ("this source matches the deployed bytecode" if src.get("matches_deployed")
                else "this source is NOT proven to match the deployed bytecode")
        return out[:1] + (["and %d more place(s): see the full report" % more] if more else []), note
    if src.get("dependencies"):
        d = src["dependencies"][0]
        note = ("this source matches the deployed bytecode" if src.get("matches_deployed")
                else "this source is NOT proven to match the deployed bytecode")
        return ["no line of the program's own; it comes from %s (%s:%d)" % (d["crate"], d["file"], d["line"])], note
    for b in w.get("bytecode", []):
        if b.get("precompile_id"):
            return ["bytecode only: where the code compares an id with %s" % b["precompile_id"]], None
        return ["bytecode only: %s call at file offset %s" % (b["syscall"], b["offset"])], None
    if f["id"].startswith("QR-UPGRADE"):
        return ["no code change: the program's upgrade authority"], None
    ev = f["dependency"]["evidence"]          # a source scan: its evidence lines already are file:line
    return [ev[0]] + (["and %d more place(s): see the full report" % (len(ev) - 1)] if len(ev) > 1 else []), None


def brief(rep, color=None, width=100):
    """What a maintainer needs first: what is exposed, the line to change, the first step. The proof stays in text()."""
    if color is None:
        color = (sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))) and not os.environ.get("NO_COLOR")
    st = rep["meta"].get("security_txt") or {}
    v = rep["verdict"]
    todo = [f for f in rep["findings"] if f["severity"] not in ("ok", "info")]
    out = [_c("1", rep["target"] + ("  (%s)" % st["name"] if st.get("name") else ""), color),
           _c(VERDICT_COLOR[v["label"]], " %s " % v["label"], color)
           + "  %d finding(s) to plan for" % len(todo), ""]
    row = lambda k, s: textwrap.fill(s, width, initial_indent="  %-8s" % k, subsequent_indent=" " * 10,
                                     break_long_words=False, break_on_hyphens=False)
    for f in todo:
        out.append("%s %s" % (_c(SEV_COLOR[f["severity"]], f["severity"].upper(), color), _c("1", f["title"], color)))
        places, note = brief_places(f)
        for i, p in enumerate(places):
            out.append(row("" if i else "change", p))
        if note:
            out.append(row("source", note))
        if f.get("consider"):
            out.append(row("first", _first_sentence(f["consider"][0]).replace(" shown below", "")))
        out.append("")
    listed = [f for f in rep["findings"] if f["id"].startswith("QR-IDLIST")]
    for f in listed:                          # never shown as clean: the id is there, its use is not confirmed
        out += [row("check", "a signature precompile id (%s) is listed, use not confirmed: look in the code"
                    % f["id"].rsplit("-", 1)[-1].lower().replace("ed", "Ed")), ""]
    out.append(row("limits", "a dependency, not a proof that it runs or can be exploited" if todo or listed
                   else "nothing to plan for in this scan; off-chain cryptography is not covered"))
    out.append(row("wrong?", "tell us which line: " + ISSUES_URL))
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
        wl = where_lines(f, rep)
        if wl:
            L += ["**Where to change it**", ""]
            for x in wl:
                if x.startswith("    from: "):
                    L.append("  from `%s`" % x[10:].replace("`", "'"))
                elif x.startswith("    "):
                    L.append("  `%s`" % x.strip().replace("`", "'"))
                else:
                    L.append("- " + x)
            L.append("")
        if f["severity"] != "ok":
            L += ["**Runtime usage.** " + f["runtime_usage"], "",
                  "**Security risk.** " + risk["why"], "",
                  "Exploitability: not assessed (we did not test whether this can be exploited).", "",
                  "**Migration path**", ""]
            for mg in risk["migration"]:
                L.append("- [%s](%s)" % (mg["text"], mg["url"]) if mg["url"] else "- " + mg["text"])
            L.append("")
            if f.get("consider"):
                L += ["**What to consider for the migration**", ""]
                L += ["%d. %s" % (i, c) for i, c in enumerate(f["consider"], 1)] + [""]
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
                                   "help": {"text": "\n".join([m["text"] + (" " + m["url"] if m["url"] else "")
                                                               for m in risk["migration"]] +
                                                              ["%d. %s" % (i, c) for i, c in
                                                               enumerate(f.get("consider") or [], 1)])},
                                   "properties": {"threat": f["threat"]}})
        locs = []
        src = (f.get("where_to_change") or {}).get("source") or {}
        for st in src.get("sites", []):
            locs.append({"physicalLocation": {"artifactLocation": {"uri": st["file"]},
                                              "region": {"startLine": st["line"]}},
                         "message": {"text": "in fn %s" % st["function"] if st.get("function") else st["code"]}})
        for d in src.get("dependencies", []):
            locs.append({"physicalLocation": {"artifactLocation": {"uri": d["file"]}, "region": {"startLine": d["line"]}},
                         "message": {"text": "declares %s" % d["crate"]}})
        for e in dep["evidence"]:
            mm = re.match(r"^(\S+?):(\d+)\s", e)
            if mm and f["category"] == "source":
                locs.append({"physicalLocation": {"artifactLocation": {"uri": mm.group(1)},
                                                  "region": {"startLine": int(mm.group(2))}}})
        if not locs:
            locs = [{"logicalLocations": [{"name": rep["target"], "kind": "module"}]}]
        props = {"dependency_evidence": dep["evidence"], "runtime_usage": f["runtime_usage"],
                 "security_risk": risk["why"], "exploitability": "not assessed",
                 "consider": f.get("consider") or [], "where_to_change": f.get("where_to_change") or {}}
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
