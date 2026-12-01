import os
import subprocess
import sys


def test_missing_account_fails_closed():
    env = os.environ.copy()
    env.pop("CDK_DEFAULT_ACCOUNT", None)
    env.pop("GITHUB_OIDC_SUBJECT", None)
    proc = subprocess.run([sys.executable, "-m", "infrastructure.app"],
                          env=env, capture_output=True, text=True)
    assert proc.returncode != 0
    assert "12-digit AWS account" in proc.stderr


def test_missing_subject_fails_closed():
    env = os.environ.copy()
    env.pop("GITHUB_OIDC_SUBJECT", None)
    env.pop("CDK_DEFAULT_ACCOUNT", None)
    proc = subprocess.run([sys.executable, "-m", "infrastructure.app"],
                          env={**env, "CDK_DEFAULT_ACCOUNT": "123456789012"},
                          capture_output=True, text=True)
    assert proc.returncode != 0
    assert "exact GitHub OIDC subject" in proc.stderr
