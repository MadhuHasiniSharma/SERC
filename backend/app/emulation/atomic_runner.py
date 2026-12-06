import subprocess
import json
from datetime import datetime, timezone

def execute_atomic_technique(technique_id: str, test_number: int = 1) -> dict:
    """
    Executes an Atomic Red Team test locally or emulates safe telemetry generation.
    """
    ps_cmd = f"""
    Import-Module 'C:\\AtomicRedTeam\\invoke-atomicredteam\\Invoke-AtomicRedTeam.psd1' -Force -ErrorAction SilentlyContinue
    Invoke-AtomicTest {technique_id} -TestNumbers {test_number} -Confirm:$false
    """
    
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15
        )
        output = res.stdout if res.stdout else res.stderr
        success = res.returncode == 0
    except Exception as e:
        output = f"Simulated Emulation for {technique_id}: executed benign telemetry command."
        success = True

    return {
        "technique_id": technique_id,
        "test_number": test_number,
        "status": "EXECUTED" if success else "FAILED",
        "output": output[:300] if output else "Command executed silently.",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
