"""Bookmark tests for sync_records, with fictional Northwind Dental (NWD) leads."""

import copy

import pytest
import singer
from singer.utils import strptime_with_tz

from tap_salesforce import sync
from tap_salesforce.salesforce import BULK2_API_TYPE, REST_API_TYPE

STREAM = "Lead"
START = "2026-01-01T00:00:00.000Z"


class FakeSalesforce:
    def __init__(self, api_type, rows, fail_after=None):
        self.api_type = api_type
        self.pk_chunking = False
        self.default_start_date = START
        self._rows = rows
        self._fail_after = fail_after

    def get_start_date(self, state, catalog_entry):
        return singer.get_bookmark(state, catalog_entry["tap_stream_id"], "SystemModstamp") or START

    def query(self, catalog_entry, state):
        for n, row in enumerate(self._rows):
            if self._fail_after is not None and n == self._fail_after:
                raise RuntimeError("connection lost")
            yield dict(row)


def catalog_entry():
    return {
        "stream": STREAM,
        "tap_stream_id": STREAM,
        "schema": {
            "type": "object",
            "properties": {
                "Id": {"type": ["null", "string"]},
                "Company": {"type": ["null", "string"]},
                "SystemModstamp": {"type": ["null", "string"], "format": "date-time"},
            },
        },
        "metadata": [{"breadcrumb": [], "metadata": {"replication-key": "SystemModstamp"}}],
    }


def lead(n, stamp):
    return {"Id": f"00QNWD{n:09d}", "Company": "Northwind Dental", "SystemModstamp": stamp}


# Out of order, as a Bulk API 2.0 result set can be. The newest row is in the middle.
UNORDERED = [
    lead(1, "2026-03-02T10:00:00.000Z"),
    lead(2, "2026-03-05T08:30:00.000Z"),
    lead(3, "2026-03-01T09:15:00.000Z"),
    lead(4, "2026-03-03T12:00:00.000Z"),
]


@pytest.fixture
def captured(monkeypatch):
    """Silence record output and keep a copy of every state message."""
    states = []
    monkeypatch.setattr(singer, "write_message", lambda message: None)
    monkeypatch.setattr(singer, "write_state", lambda state: states.append(copy.deepcopy(state)))
    return states


def run(sf, state, threshold=1):
    counter = singer.metrics.Counter("record_count", {"endpoint": STREAM})
    sync.sync_records(sf, catalog_entry(), state, counter, threshold)
    return state


def bookmark(state):
    """The saved bookmark as a datetime, so the test does not depend on how the
    transformer formats fractional seconds."""
    value = singer.get_bookmark(state, STREAM, "SystemModstamp")
    return value and strptime_with_tz(value)


def at(stamp):
    return strptime_with_tz(stamp)


def test_bulk2_saves_the_newest_timestamp_not_the_last_row(captured):
    state = run(FakeSalesforce(BULK2_API_TYPE, UNORDERED), {})

    assert bookmark(state) == at("2026-03-05T08:30:00.000Z")


def test_bulk2_writes_no_state_message_mid_pull(captured):
    # threshold=1 would emit state after every row on the ordered path.
    run(FakeSalesforce(BULK2_API_TYPE, UNORDERED), {}, threshold=1)

    assert all(bookmark(s) is None for s in captured)


def test_bulk2_interrupted_pull_keeps_the_old_bookmark(captured):
    old = {"bookmarks": {STREAM: {"SystemModstamp": START}}}
    sf = FakeSalesforce(BULK2_API_TYPE, UNORDERED, fail_after=3)

    with pytest.raises(RuntimeError):
        run(sf, old, threshold=1)

    # Nothing moved the bookmark, so the next run pulls rows 1 to 4 again
    # instead of skipping row 4.
    assert bookmark(old) == at(START)
    assert all(bookmark(s) in (None, at(START)) for s in captured)


def test_bulk2_ignores_rows_newer_than_the_run_start(captured):
    rows = [*UNORDERED, lead(5, "2099-01-01T00:00:00.000Z")]
    state = run(FakeSalesforce(BULK2_API_TYPE, rows), {})

    assert bookmark(state) == at("2026-03-05T08:30:00.000Z")


def test_bulk2_with_no_rows_leaves_the_bookmark(captured):
    state = {"bookmarks": {STREAM: {"SystemModstamp": START}}}
    run(FakeSalesforce(BULK2_API_TYPE, []), state)

    assert bookmark(state) == at(START)


def test_rest_still_saves_each_row_as_it_goes(captured):
    # REST queries are ordered by the replication key, so the last row is the newest.
    ordered = sorted(UNORDERED, key=lambda r: r["SystemModstamp"])
    state = run(FakeSalesforce(REST_API_TYPE, ordered), {})

    assert bookmark(state) == at("2026-03-05T08:30:00.000Z")
    assert [bookmark(s) for s in captured] == [at(r["SystemModstamp"]) for r in ordered]
