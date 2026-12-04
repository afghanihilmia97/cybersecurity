import os
import tempfile

TEST_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
TEST_DB.close()
os.environ["AI_SECURITY_DB_PATH"] = TEST_DB.name
os.environ["AI_SECURITY_DISABLE_SCHEDULER"] = "1"
os.environ["AI_SECURITY_NOTIFY"] = "0"
