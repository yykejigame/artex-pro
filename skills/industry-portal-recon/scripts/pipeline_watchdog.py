#!/usr/bin/env python3
"""Sync copy — canonical in ARTEX-baarai-0.6.0."""
import runpy
import os
import sys

ROOT = os.path.expanduser("~/Workspace/ARTEX-baarai-0.6.0")
SCRIPT = os.path.join(ROOT, "skills/industry-portal-recon/scripts/pipeline_watchdog.py")
if not os.path.isfile(SCRIPT):
    sys.stderr.write(f"missing canonical script: {SCRIPT}\n")
    sys.exit(1)
runpy.run_path(SCRIPT, run_name="__main__")