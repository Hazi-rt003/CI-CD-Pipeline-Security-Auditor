"""pytest configuration, loaded automatically before any test module.

The file MUST be named conftest.py: pytest only auto-loads that exact
name. Without it the tests would run against the real database in
backend/auditor.db and wipe it.
"""

import os
import tempfile

# Marker that identifies the throwaway test database.
TEST_DATABASE_MARKER = "auditor-tests-"

# Point the app at a throwaway SQLite database before it is imported.
_test_directory = tempfile.mkdtemp(prefix=TEST_DATABASE_MARKER)
os.environ["DATABASE_URL"] = f"sqlite:///{_test_directory}/test.db"
os.environ["ALLOW_LOCAL_REPOSITORIES"] = "true"
# Signing key for the test run only.
os.environ["SECRET_KEY"] = "test-secret-key-that-is-long-enough-for-hs256-0123456789"
