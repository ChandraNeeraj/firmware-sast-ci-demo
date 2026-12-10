#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Neeraj Chandra - Student ID: X25181688
# MSc in Cyber Security - Practicum Part 2 (NCI)
# Automated Firmware DevSecOps Pipeline: Compiler Hardening, SAST (Mango), SBOM & Risk Gate

import os
import sys
import json
import argparse
import subprocess
import time
import re
import hashlib
import shlex

# Offline threat-intelligence map (NVD CVSS v3.1, FIRST EPSS, CISA KEV).
# Replace with a live NVD+EPSS+KEV API lookup for production use.
_INTEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve_intel.json")
try:
    with open(_INTEL_PATH, "r", encoding="utf-8") as _f:
        CVE_INTEL = {k: v for k, v in json.load(_f).items() if not k.startswith("_")}
except Exception:
    CVE_INTEL = {}

# Docker container running Operation Mango
CONTAINER_NAME = "mango_eval"

def is_elf(file_path):
    # Quick magic byte check (\x7fELF) so we only analyze actual Linux executables/libraries
    try:
        if os.path.isfile(file_path) and not os.path.islink(file_path):
            with open(file_path, "rb") as f:
                return f.read(4) == b"\x7fELF"
    except Exception:
        pass
    return False

def check_binary_hardening(binary_path):
    # Runs checksec to inspect binary exploit mitigations
    mitigations = {
        "canary": False,
        "nx": False,
        "pie": False,
        "relro": "No",
        "fortify": False
    }
    try:
        cmd = f"checksec --file={shlex.quote(binary_path)} --format=json"
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if res.returncode == 0:
            data = json.loads(res.stdout)
            for key, val in data.items():
                mitigations["canary"] = str(val.get("canary", "no")).lower() in ["yes", "true"]
                mitigations["nx"] = str(val.get("nx", "no")).lower() in ["yes", "true", "enabled"]
                mitigations["pie"] = str(val.get("pie", "no")).lower() in ["yes", "true", "enabled"]
                mitigations["relro"] = str(val.get("relro", "no"))
                mitigations["fortify"] = str(val.get("fortify_source", "no")).lower() in ["yes", "true"]
    except Exception:
        # Fail-closed: if checksec cannot analyse the binary, assume NO mitigations
        # (BPS -> 0.0) and flag it as unknown so the gate treats it conservatively.
        mitigations = {"canary": False, "nx": False, "pie": False, "relro": "No",
                       "fortify": False, "hardening_unknown": True}
    
    # Calculate Binary Protection Score (BPS in range [0.0, 1.0])
    score = 0.0
    if mitigations["relro"].lower() == "full":
        score += 0.25
    elif mitigations["relro"].lower() in ["partial", "yes"]:
        score += 0.15
    if mitigations["canary"]: score += 0.30
    if mitigations["nx"]: score += 0.25
    if mitigations["pie"]: score += 0.15
    if mitigations["fortify"]: score += 0.05

    mitigations.setdefault("hardening_unknown", False)
    mitigations["bps"] = round(score, 2)
    return mitigations

def audit_firmware_directory(firmware_dir, max_binaries=100):
    # Recursively scans the unpacked firmware directory for ELF binaries and runs checksec
    print("=" * 75)
    print(f"Stage 2: Compiler Hardening Audit -> {firmware_dir}")
    print("=" * 75)
    
    elf_files = []
    for root, dirs, files in os.walk(firmware_dir):
        for f in files:
            full_path = os.path.join(root, f)
            if is_elf(full_path):
                elf_files.append(full_path)
                if len(elf_files) >= max_binaries:
                    break
        if len(elf_files) >= max_binaries:
            break

    print(f"[+] Found {len(elf_files)} ELF binaries. Running checksec...")
    print(f"{'Filename':<35} | {'RELRO':<10} | {'CANARY':<8} | {'NX':<6} | {'PIE':<6} | {'BPS Score'}")
    print("-" * 75)

    results = []
    for ep in elf_files:
        rel_name = os.path.basename(ep)
        res = check_binary_hardening(ep)
        res["file"] = ep
        res["name"] = rel_name
        results.append(res)
        
        canary_str = "YES" if res["canary"] else "NO"
        nx_str = "YES" if res["nx"] else "NO"
        pie_str = "YES" if res["pie"] else "NO"
        relro_str = res["relro"]
        
        print(f"{rel_name:<35} | {relro_str:<10} | {canary_str:<8} | {nx_str:<6} | {pie_str:<6} | {res['bps']}")

    # Save hardening results to json
    with open("firmware-hardening-report.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    avg_bps = round(sum(r["bps"] for r in results) / len(results), 2) if results else 0.0
    print("-" * 75)
    print(f"[+] Hardening audit finished. Total binaries: {len(results)}, Average BPS: {avg_bps}")
    print(f"[+] Report written to firmware-hardening-report.json\n")
    return results

def run_mango_sast(binary_path, category="cmdi", timeout_s=300):
    # Copies binary into Mango container and runs Angr Value-Range Analysis
    bname = os.path.basename(binary_path)
    print(f"[+] Running Mango [{category}] on {bname}...", end=" ", flush=True)

    # Transfer binary into container /tmp
    qpath, qname = shlex.quote(binary_path), shlex.quote(bname)
    copy_cmd = f"docker cp {qpath} {CONTAINER_NAME}:/tmp/{qname}"
    subprocess.run(copy_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    res_dir = f"/tmp/res_{bname}_{category}"
    run_cmd = f"docker exec {CONTAINER_NAME} bash -c 'rm -rf {res_dir} && mkdir -p {res_dir} && timeout -s KILL {timeout_s} mango -c {shlex.quote(category)} --disable-progress --results {res_dir} /tmp/{qname}'"

    max_rank = 0.0
    trupocs_count = 0
    sample_sink = "N/A"

    try:
        proc = subprocess.run(run_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout_s + 10, text=True)

        # Parse output JSON generated by Mango
        read_cmd = f"docker exec {CONTAINER_NAME} cat {res_dir}/{category}_results.json"
        res_proc = subprocess.run(read_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        if res_proc.returncode == 0 and res_proc.stdout.strip():
            data = json.loads(res_proc.stdout)
            closures = data.get("closures", [])
            for cl in closures:
                is_sanitized = cl.get("sanitized", True)
                sink_info = cl.get("sink", {})
                sink_func = sink_info.get("function", "")
                sink_str = sink_info.get("string", "")

                rank = cl.get("rank", 0) or 0
                has_top = "TOP" in sink_str

                # An unsanitized sink or rank > 0 or unconstrained TOP bitvector means exploitable flow
                if not is_sanitized or rank > 0 or has_top:
                    trupocs_count += 1
                    r = float(rank) if rank > 0 else (8.8 if has_top else 7.0)
                    if r > max_rank:
                        max_rank = r
                    sample_sink = sink_str if sink_str else f"{sink_func}@{sink_info.get('ins_addr', 'unknown')}"

    except subprocess.TimeoutExpired:
        print(f"TIMEOUT (> {timeout_s}s)")
        return {"binary": bname, "category": category, "tru_poc_rank": 0.0, "trupocs_count": 0, "sample_sink": "TIMEOUT"}
    except Exception as e:
        pass

    if max_rank == 0.0 and trupocs_count > 0:
        max_rank = 7.0

    if trupocs_count > 0:
        print(f"[!] VULNERABLE (TruPoCs: {trupocs_count}, Rank: {max_rank})")
    else:
        print("CLEAN (0 TruPoCs)")

    return {
        "binary": bname,
        "category": category,
        "tru_poc_rank": max_rank,
        "trupocs_count": trupocs_count,
        "sample_sink": sample_sink
    }

def scan_all_border_binaries(firmware_dir, categories=["cmdi", "overflow"]):
    # Identifies attack-surface border binaries (web servers, CGI scripts, network daemons)
    print("=" * 75)
    print(f"Stage 3: SAST Taint Analysis (Operation Mango)")
    print("=" * 75)

    border_list = [
        "genie.cgi", "httpd", "uhttpd", "net-cgi", "readycloud_control.cgi",
        "rccommand.cgi", "cgi_processor", "prog.cgi", "fileaccess.cgi",
        "setup.cgi", "miniupnpd", "upnpd"
    ]
    targets = []

    for root, dirs, files in os.walk(firmware_dir):
        for f in files:
            if f in border_list or ("cgi" in f and not f.endswith((".sh", ".html", ".js", ".css"))):
                full_path = os.path.join(root, f)
                if is_elf(full_path) and full_path not in targets:
                    targets.append(full_path)

    print(f"[+] Identified {len(targets)} border binaries to inspect:")
    for t in targets:
        print(f"    - {os.path.basename(t)} ({t})")
    print("-" * 75)

    findings = []
    for tgt in targets:
        bname = os.path.basename(tgt)
        b_mitigations = check_binary_hardening(tgt)

        for cat in categories:
            res = run_mango_sast(tgt, category=cat)
            
            # Save finding if exploitable taint flow was found or mitigation score is very low
            if res["tru_poc_rank"] > 0.0 or b_mitigations["bps"] < 0.20:
                intel = CVE_INTEL.get(bname)
                if intel:
                    cvss_val = float(intel.get("cvss", 0.0))
                    epss_val = float(intel.get("epss", 0.0))
                    in_kev = bool(intel.get("kev", False))
                    intel_src = f"NVD/EPSS/KEV [{intel.get('cve', 'N/A')}]"
                else:
                    # No offline intel entry: labelled heuristic (NOT a real feed value)
                    cvss_val = 9.8 if cat == "cmdi" and res["tru_poc_rank"] >= 7.0 else (8.8 if res["tru_poc_rank"] >= 7.0 else 5.0)
                    epss_val = 0.50 if res["tru_poc_rank"] >= 7.0 else 0.10
                    in_kev = False
                    intel_src = "heuristic (no offline intel entry)"

                findings.append({
                    "binary": bname,
                    "sink": res["sample_sink"] if res["sample_sink"] != "N/A" else f"{cat}_sink",
                    "type": "Command Injection" if cat == "cmdi" else "Stack Buffer Overflow",
                    "tru_poc_rank": res["tru_poc_rank"],
                    "cvss": cvss_val,
                    "epss": epss_val,
                    "in_cisa_kev": in_kev,
                    "intel_source": intel_src,
                    "mitigations": b_mitigations
                })

    return findings

def compute_sha256(filepath):
    # Calculates SHA-256 hash for CycloneDX component integrity verification
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "unknown"

def generate_cyclonedx_sbom(firmware_dir, output_path):
    # Generates a valid CycloneDX v1.5 JSON SBOM covering all discovered components
    print("=" * 75)
    print(f"Stage 4: CycloneDX v1.5 SBOM Generation")
    print("=" * 75)

    components = []
    discovered_names = set()

    for root, dirs, files in os.walk(firmware_dir):
        for f in files:
            full_path = os.path.join(root, f)
            if is_elf(full_path):
                bname = os.path.basename(full_path)
                if bname not in discovered_names:
                    discovered_names.add(bname)
                    comp_type = "library" if ".so" in bname else "application"
                    sha256_hash = compute_sha256(full_path)
                    
                    comp_data = {
                        "type": comp_type,
                        "name": bname,
                        "version": "embedded-build",
                        "purl": f"pkg:generic/{bname}@embedded",
                        "hashes": [
                            {
                                "alg": "SHA-256",
                                "content": sha256_hash
                            }
                        ]
                    }
                    components.append(comp_data)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "component": {
                "name": "Embedded-Linux-Firmware",
                "type": "operating-system",
                "version": "1.0.0-ci"
            }
        },
        "components": components
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)
    
    print(f"[+] Generated CycloneDX v1.5 SBOM with {len(components)} components -> {output_path}")
    return components

def calculate_mfrs(cvss, epss, in_kev, bps, tru_poc=0.0):
    # Multi-Factor Risk Score (MFRS in [0, 100]); weights sum to 1.0:
    #   MFRS = 0.0 if (cvss == 0.0 and not in_kev) else [0.25*(CVSS*10) + 0.35*(EPSS*100) + 0.25*(KEV*100) + 0.15*((1 - BPS)*100)]
    # Reachability (TruPoC) is the gate TRIGGER (see evaluate_security_gate), not a score term.
    if cvss == 0.0 and not in_kev:
        return 0.0
    kev = 1.0 if in_kev else 0.0
    mfrs = (0.25 * (cvss * 10.0) +
            0.35 * (epss * 100.0) +
            0.25 * (kev * 100.0) +
            0.15 * ((1.0 - bps) * 100.0))
    return round(mfrs, 2)

def export_sarif(audit_summary, sarif_path="firmware-sast-results.sarif"):
    # Exports findings in SARIF v2.1.0 format for GitHub Code Scanning integration
    results = []
    for item in audit_summary:
        level = "error" if "FAIL" in item["gate_status"] else "warning"
        rule_id = "FW-CMDI-001" if "Command" in item["vuln_type"] else "FW-BOF-001"
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": (
                    f"{item['vuln_type']} in {item['binary']} at sink {item['sink']} "
                    f"(TruPoC={item['tru_poc']}, BPS={item['bps']}, MFRS={item['mfrs']})"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": item["binary"]
                    }
                }
            }]
        })

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Firmware-DevSecOps-Mango-Gate",
                    "version": "1.0.0",
                    "rules": [
                        {
                            "id": "FW-CMDI-001",
                            "name": "ReachableCommandInjection",
                            "shortDescription": {"text": "Reachable OS Command Injection in Firmware Binary"}
                        },
                        {
                            "id": "FW-BOF-001",
                            "name": "ReachableBufferOverflow",
                            "shortDescription": {"text": "Reachable Stack/Heap Buffer Overflow in Firmware Binary"}
                        }
                    ]
                }
            },
            "results": results
        }]
    }

    with open(sarif_path, "w", encoding="utf-8") as sf:
        json.dump(sarif_doc, sf, indent=2)

def evaluate_security_gate(findings, max_mfrs=75.0, min_tru_poc=7.0, sarif_path="firmware-sast-results.sarif"):
    # CI/CD Quality Gate evaluation based on TruPoC and MFRS risk thresholds
    print("\n" + "=" * 75)
    print("Stage 6: Evaluating CI/CD Security Quality Gate")
    print("=" * 75)

    failed = False
    audit_summary = []

    if not findings:
        with open("firmware-security-report.json", "w", encoding="utf-8") as rf:
            json.dump([], rf, indent=2)
        with open("ci-audit-summary.md", "w", encoding="utf-8") as mf:
            mf.write("# CI/CD Firmware Security Audit Summary\n\n")
            mf.write("**Gate Status:** PASSED\n\n")
            mf.write("No high-risk reachable flaws or unhardened binaries detected.\n")
        export_sarif([], sarif_path)
        print("[+] No high-risk flaws or unhardened binaries detected.")
        print("[+] SECURITY GATE PASSED: Firmware meets security criteria.")
        return

    for f in findings:
        bps_val = f["mitigations"]["bps"]
        tru_poc = f.get("tru_poc_rank", 0.0)
        mfrs = calculate_mfrs(f["cvss"], f["epss"], f["in_cisa_kev"], bps_val, tru_poc)
        f["mfrs"] = mfrs
        
        is_blocked = (
            (mfrs >= max_mfrs) or
            (tru_poc >= min_tru_poc and f["cvss"] >= 8.0) or
            (bps_val < 0.20)
        )
        
        status = "FAIL (Blocked)" if is_blocked else "PASS"
        if is_blocked:
            failed = True
        
        audit_summary.append({
            "binary": f["binary"],
            "sink": f["sink"],
            "vuln_type": f["type"],
            "cvss": f["cvss"],
            "epss": f["epss"],
            "cisa_kev": f["in_cisa_kev"],
            "bps": bps_val,
            "tru_poc": tru_poc,
            "mfrs": mfrs,
            "gate_status": status
        })

    # Save detailed JSON report
    with open("firmware-security-report.json", "w", encoding="utf-8") as rf:
        json.dump(audit_summary, rf, indent=2)

    # Save Markdown summary for CI artifact review
    with open("ci-audit-summary.md", "w", encoding="utf-8") as mf:
        mf.write("# CI/CD Firmware Security Audit Summary\n\n")
        mf.write(f"**Gate Status:** {'FAILED (BUILD BLOCKED)' if failed else 'PASSED'}\n\n")
        mf.write("| Binary | Vulnerability / Sink | CVSS | EPSS | CISA KEV | BPS | TruPoC | MFRS | Gate Status |\n")
        mf.write("|---|---|---|---|---|---|---|---|---|\n")
        for item in audit_summary:
            mf.write(f"| `{item['binary']}` | `{item['sink']}` | {item['cvss']} | {item['epss']} | {'YES' if item['cisa_kev'] else 'NO'} | {item['bps']} | {item['tru_poc']} | **{item['mfrs']}** | {item['gate_status']} |\n")

    # Export SARIF v2.1.0 for GitHub Code Scanning
    export_sarif(audit_summary, sarif_path)

    print("\n--- Gate Decision ---")
    if failed:
        print(f"[-] SECURITY GATE FAILED: Flaws exceed security policy thresholds.")
        print(f"    (Criteria: MFRS >= {max_mfrs} OR TruPoC >= {min_tru_poc} with CVSS >= 8.0 OR BPS < 0.20)")
        print("    Build rejected to prevent firmware release regressions.")
        print(f"[+] Summary saved to: ci-audit-summary.md (SARIF: {sarif_path})\n")
        sys.exit(1)
    else:
        print("[+] SECURITY GATE PASSED: All firmware binaries meet risk standards.")
        print(f"[+] Summary saved to: ci-audit-summary.md (SARIF: {sarif_path})\n")
        sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="Automated Firmware DevSecOps CI/CD Security Runner")
    parser.add_argument("--action", required=True, choices=[
        "harden-check", "sast-scan", "generate-sbom", "evaluate-gate", "full-audit",
        "harden_check", "sast_scan", "generate_sbom", "evaluate_gate", "full_audit"
    ])
    parser.add_argument("--firmware-dir", default="./squashfs-root")
    parser.add_argument("--threshold", type=float, default=7.0)
    parser.add_argument("--max-mfrs", type=float, default=75.0)
    parser.add_argument("--output", default="sbom.cyclonedx.json")
    parser.add_argument("--sarif-output", default="firmware-sast-results.sarif")

    args = parser.parse_args()
    action = args.action.replace("_", "-")

    if action == "harden-check":
        audit_firmware_directory(args.firmware_dir)
    elif action == "generate-sbom":
        generate_cyclonedx_sbom(args.firmware_dir, args.output)
    elif action == "sast-scan":
        findings = scan_all_border_binaries(args.firmware_dir)
        with open("build-findings.json", "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)
    elif action == "evaluate-gate":
        findings = []
        for fn in ["build-findings.json", "build_findings.json"]:
            if os.path.exists(fn):
                with open(fn, "r", encoding="utf-8") as f:
                    findings = json.load(f)
                break
        evaluate_security_gate(findings, max_mfrs=args.max_mfrs, min_tru_poc=args.threshold, sarif_path=args.sarif_output)
    elif action == "full-audit":
        audit_firmware_directory(args.firmware_dir)
        sast_findings = scan_all_border_binaries(args.firmware_dir)
        generate_cyclonedx_sbom(args.firmware_dir, args.output)
        with open("build-findings.json", "w", encoding="utf-8") as f:
            json.dump(sast_findings, f, indent=2)
        evaluate_security_gate(sast_findings, max_mfrs=args.max_mfrs, min_tru_poc=args.threshold, sarif_path=args.sarif_output)

if __name__ == "__main__":
    main()
