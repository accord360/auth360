import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from sales_genie.errors import FlowError
from sales_genie.journal import Journal


def test_concurrent_admission_restart_and_binding(config):
    journal = Journal(config.journal_path)
    binding = {"owner": "ownerhash", "session": "sessionhash", "conversation": "conversation"}
    journal.review(
        "operation", **binding, kind="send", digest="payloadhash", expires=time.time() + 60
    )
    with pytest.raises(FlowError):
        journal.approve("operation", **{**binding, "owner": "other"}, digest="payloadhash")
    journal.approve("operation", **binding, digest="payloadhash")

    def admit(_):
        try:
            journal.admit("operation", **binding, digest="payloadhash")
            return True
        except FlowError:
            return False

    with ThreadPoolExecutor(max_workers=4) as executor:
        assert sum(executor.map(admit, range(8))) == 1
    restarted = Journal(config.journal_path)
    assert restarted.unknown("ownerhash")[0]["id"] == "operation"
    assert not restarted.unknown("other-owner")
    with pytest.raises(FlowError):
        restarted.admit("operation", **binding, digest="payloadhash")
    assert config.journal_path.stat().st_mode & 0o777 == 0o600
