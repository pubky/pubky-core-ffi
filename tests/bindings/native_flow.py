"""Run an async flow smoke test against a loopback relay that never approves."""
import asyncio
import pathlib
import socket
import subprocess
import sys


async def check(relay):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "bindings/python"))
    from pubkycore import pubkycore as pc
    config = pc.GrantAuthFlowConfig("/pub/example/:rw", "example.app", None, None,
                                   relay, None, None, None, None, None, None, None)
    a, b = pc.begin_auth_flow(config), pc.begin_auth_flow(config)
    saved = b.save()
    wait = asyncio.create_task(a.wait_for_approval())
    await asyncio.sleep(0)
    a.cancel()
    try:
        await asyncio.wait_for(wait, 3)
    except pc.PubkyCoreError.Cancelled:
        pass
    else:
        raise AssertionError("cancelled wait succeeded")
    assert b.save().authorization_url == saved.authorization_url
    b.cancel()
    restored = pc.resume_auth_flow(saved)
    restored.cancel()
    try:
        await restored.poll_approval()
    except pc.PubkyCoreError.Cancelled:
        pass
    else:
        raise AssertionError("cancelled poll succeeded")
    # The legacy blocking waiter takes the flow out of the global slot.
    # Cancellation must still reach it once that has happened.
    pc.start_grant_auth_flow_with_config(config)
    legacy = asyncio.get_running_loop().run_in_executor(None, pc.await_grant_auth_flow)
    for _ in range(300):
        try:
            pc.save_grant_auth_flow()
        except pc.PubkyCoreError.State:
            break
        await asyncio.sleep(0.01)
    else:
        pc.cancel_grant_auth_flow()
        raise AssertionError("legacy waiter did not start")
    pc.cancel_grant_auth_flow()
    try:
        await asyncio.wait_for(legacy, 3)
    except pc.PubkyCoreError.Cancelled:
        pass
    else:
        raise AssertionError("legacy wait ignored cancellation")
    print("Python independent and legacy flow cancellation passed")


if __name__ == "__main__":
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/inbox"
        if sys.argv[1:]:
            subprocess.run([*sys.argv[1:], url], timeout=20, check=True)
        else:
            asyncio.run(check(url))
