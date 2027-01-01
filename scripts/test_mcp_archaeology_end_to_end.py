"""Check a pending archaeology event in a paused single-player test save.

Read-only by default. For a disposable save, pass --choose INDEX to reject an
out-of-range option, select a visible option, then verify the stale id is refused.
Use the original option index reported by the game, not the list position.

    python scripts/test_mcp_archaeology_end_to_end.py --event cstorms.1290
    python scripts/test_mcp_archaeology_end_to_end.py --event cstorms.1290 --choose 2
"""
import argparse
import time

from test_mcp_session_end_to_end import Mcp


def run(m, args):
    def query(name, **params):
        ok, data = m.tool("stellaris_" + name, params)
        if not ok:
            raise RuntimeError(str(data))
        return data

    status = query("get_status")
    if not status.get("is_paused"):
        raise RuntimeError("Pause the test save first")
    matches = [e for e in query("get_active_events")
               if e.get("kind") == "archaeology" and e.get("event_key") == args.event
               and (args.site is None or e["site_id"] == args.site)]
    if len(matches) != 1:
        raise RuntimeError(f"Expected one pending {args.event}, found {len(matches)}. Check --site.")
    event = matches[0]
    window = event["window_id"]
    if not any(e.get("window_id") == window and e.get("site_id") == event["site_id"]
               for e in status["pending_events"]):
        raise AssertionError("Choice missing from get_status")
    options = event["options"]
    if not options or len({o["index"] for o in options}) != len(options):
        raise AssertionError("Missing options or duplicate indices")
    print(event["site_id"], event["title"], options)
    if args.choose is None:
        return
    if not any(o["index"] == args.choose and o["is_valid"] for o in options):
        raise ValueError("Choose an enabled, visible option")

    def reject(index):
        ok, data = m.tool("stellaris_resolve_event", {"window_id": window, "option_index": index})
        if ok or "-32015" not in str(data):
            raise AssertionError(f"Expected option rejection, got {data}")

    reject(999)
    if event not in query("get_active_events"):
        raise AssertionError("Rejected option changed the pending event")
    result = query("resolve_event", window_id=window, option_index=args.choose)
    if not result.get("success") or result.get("selected_option") != args.choose:
        raise AssertionError(result)
    for _ in range(20):
        time.sleep(0.2)
        if all(e["window_id"] != window for e in query("get_active_events")):
            break
    else:
        raise AssertionError("The selected choice is still pending")
    reject(args.choose)
    print("PASS: selection posted, choice removed, duplicate rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--site", type=int)
    parser.add_argument("--choose", type=int)
    args = parser.parse_args()
    client = Mcp()
    try:
        run(client, args)
    finally:
        client.close()
