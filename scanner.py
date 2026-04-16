import os
import re
import json
import sys

def scan_file(filepath, rules):
    """Scans a single file for patterns defined in the rules."""
    findings = []
    try:
        # Open with encoding and error handling for robustness
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        
        for rule in rules:
            try:
                # Compile regex for efficiency
                regex = re.compile(rule['pattern'])
                for line_num, line in enumerate(lines, 1):
                    if regex.search(line):
                        finding = {
                            "id": rule['id'],
                            "message": rule['message'],
                            "file": filepath,
                            "line": line_num,
                            "severity": rule['severity']
                        }
                        findings.append(finding)
            except re.error:
                print(f"Warning: Invalid regex pattern in rule {rule['id']}: {rule['pattern']}")
    except Exception as e:
        print(f"Warning: Could not scan file {filepath}. Reason: {e}")
    
    return findings

# --- Configuration Section ---
# This is the most robust way to get paths inside a containerized GitHub Action.
# The rules file is at the root because of 'COPY . /' in the Dockerfile.
RULES_FILE_PATH = '/rules.json'

# The directory to scan is passed as the first command-line argument.
if len(sys.argv) > 1:
    SCAN_DIRECTORY = sys.argv[1]
else:
    print("Error: Scan directory not provided.")
    sys.exit(1)

print(f"--- Running Custom JavaScript SAST Scanner on directory: '{SCAN_DIRECTORY}' ---")

# --- Main Execution ---
try:
    with open(RULES_FILE_PATH, 'r') as f:
        rules = json.load(f)
except FileNotFoundError:
    print(f"Error: Could not find rules file at {RULES_FILE_PATH}")
    sys.exit(1)

all_findings = []
# Walk through the user-provided directory
for root, dirs, files in os.walk(SCAN_DIRECTORY):
    # Excellent optimization: Skip the node_modules directory
    dirs[:] = [d for d in dirs if d != 'node_modules']
    
    for file in files:
        if file.endswith('.js') or file.endswith('.jsx'):
            full_path = os.path.join(root, file)
            all_findings.extend(scan_file(full_path, rules))

# --- Reporting Section ---
if not all_findings:
    print("✅ No vulnerabilities found.")
    sys.exit(0)
else:
    print(f"🚨 Found {len(all_findings)} vulnerabilities:")
    high_severity_found = False
    for finding in all_findings:
        print(f"  - [{finding['severity']}] {finding['file']} (Line {finding['line']}): {finding['message']}")
        if finding['severity'] in ['CRITICAL', 'HIGH']:
            high_severity_found = True
    
    if high_severity_found:
        print("\n🔥 Action FAILED due to HIGH or CRITICAL severity issues.")
        sys.exit(1)
    else:
        print("\n✅ Action PASSED with only LOW or MEDIUM severity issues.")
        sys.exit(0)