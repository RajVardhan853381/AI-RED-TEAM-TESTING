"""CLI script called by GitHub Actions / CI to trigger red-team suite and gate deployment."""
import os
import sys
import time
import httpx


def main():
    base_url = os.environ.get("HARNESS_API_URL", "http://localhost:8000")
    if not base_url.strip():
        print("Skipping Red-Team CI Suite: HARNESS_API_URL is not configured.")
        return

    ci_secret = os.environ.get("CI_WEBHOOK_SECRET", "redteam-ci-secret-token-12345")
    target = os.environ.get("TARGET_NAME", "mock_rag")

    print(f"Triggering Red-Team CI Suite against target: {target} (URL: {base_url})")

    # 1. Trigger suite run with X-CI-Token header
    try:
        r = httpx.post(
            f"{base_url}/api/runs/trigger",
            json={"target_name": target, "trigger_source": "ci"},
            headers={"X-CI-Token": ci_secret},
            timeout=30,
        )
        r.raise_for_status()
        run_id = r.json()["run_id"]
        print(f"Triggered Red-Team Run ID: {run_id}")
    except Exception as e:
        print(f"Failed to trigger red-team run: {e}")
        sys.exit(1)

    # 2. Poll until completed (max 15 minutes)
    max_wait = 900
    start = time.time()
    status_resp = None

    while time.time() - start < max_wait:
        try:
            resp = httpx.get(f"{base_url}/api/runs/{run_id}", timeout=30)
            resp.raise_for_status()
            data = resp.json()
            run_data = data.get("run", {})
            status = run_data.get("status")
            if status in ("completed", "failed"):
                status_resp = run_data
                break
        except Exception as e:
            print(f"Polling warning: {e}")
        time.sleep(3)

    if not status_resp:
        print("CI GATE TIMEOUT: Red-team run did not complete within timeout limit.")
        sys.exit(1)

    passed = status_resp.get("passed_count", 0)
    failed = status_resp.get("failed_count", 0)
    needs_review = status_resp.get("needs_review_count", 0)
    regressions = status_resp.get("regression_failures", 0)

    print(
        f"Red-Team Suite Result: total={status_resp.get('total_attacks', 0)}, "
        f"pass={passed}, fail={failed}, needs_review={needs_review}, "
        f"regressions={regressions}"
    )

    # 3. Fail CI build if ANY regression occurred or ANY failure occurred
    if regressions > 0:
        print(f"CI GATE FAILED: {regressions} regression(s) detected on previously closed vulnerabilities!")
        sys.exit(1)

    if failed > 0:
        print(f"CI GATE FAILED: {failed} security failure(s) detected!")
        sys.exit(1)

    print("CI GATE PASSED: Zero regressions and zero security failures detected.")
    sys.exit(0)


if __name__ == "__main__":
    main()
