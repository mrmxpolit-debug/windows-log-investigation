"""Read-only Event Log XML acquisition with the same normalization as EVTX."""
from src.normalization.normalizer import normalize_event, validate_event, NormalizationError


def normalize_live_xml(xml, channel, session_hash):
    try:
        event = normalize_event(xml, channel, session_hash)
        if event["channel"] is None:
            event["channel"] = channel
        validate_event(event)
        return event
    except (NormalizationError, ValueError, TypeError):
        return None


def query_channel(api, channel, maximum, session_hash):
    """Collect bounded, newest-first XML records; close every native handle."""
    if not isinstance(maximum, int) or isinstance(maximum, bool) or not 1 <= maximum <= 200_000:
        raise ValueError("max_events_per_channel must be between 1 and 200000")
    query = None
    records = []
    try:
        query = api.EvtQuery(channel, api.EvtQueryChannelPath | api.EvtQueryReverseDirection, "*")
        while len(records) < maximum:
            handles = api.EvtNext(query, min(64, maximum-len(records)), 10_000, 0)
            if not handles:
                break
            try:
                for handle in handles:
                    xml = api.EvtRender(handle, api.EvtRenderEventXml)
                    event = normalize_live_xml(xml, channel, session_hash)
                    if event is None:
                        raise RuntimeError("Invalid Windows event XML; channel collection incomplete")
                    records.append(event)
            finally:
                for handle in handles:
                    handle.Close()
    except Exception as exc:
        if getattr(exc, "winerror", None) == 5 or (exc.args and exc.args[0] == 5):
            raise PermissionError(f"Access denied reading channel {channel!r}") from exc
        raise
    finally:
        if query is not None:
            query.Close()
    return records
