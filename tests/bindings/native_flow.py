"""Run an async flow smoke test against a loopback relay that never approves.

The relay holds every long poll open and answers `GET /open` with the number
of polls still open, so a driver can check that cancelling a task released
the native wait and the relay request it owned.
"""
import asyncio
import pathlib
import socket
import subprocess
import sys
import threading


class Relay:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        port = self.listener.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}/inbox"
        self.polls = set()
        self.lock = threading.Lock()
        threading.Thread(target=self.serve, daemon=True).start()

    def open_polls(self):
        with self.lock:
            return len(self.polls)

    def serve(self):
        while True:
            conn, _ = self.listener.accept()
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                head += chunk
            if head.split(b" ", 2)[1] == b"/open":
                body = str(self.open_polls()).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                             b"Connection: close\r\n\r\n%s" % (len(body), body))
                return
            with self.lock:
                self.polls.add(conn)
            try:
                # Never answer. The poll ends when the client drops it.
                while conn.recv(4096):
                    pass
            except OSError:
                pass
            finally:
                with self.lock:
                    self.polls.discard(conn)


async def open_polls(relay, expected):
    for _ in range(250):
        if relay.open_polls() == expected:
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"expected {expected} open relay polls, saw {relay.open_polls()}")


async def check(relay):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "bindings/python"))
    from pubkycore import pubkycore as pc
    config = pc.GrantAuthFlowConfig("/pub/example/:rw", "example.app", None, None,
                                   relay.url, None, None, None, None, None, None, None)
    a, b = pc.begin_auth_flow(config), pc.begin_auth_flow(config)
    await open_polls(relay, 2)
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
    await open_polls(relay, 1)
    assert b.save().authorization_url == saved.authorization_url

    # Cancelling the Python task, not the flow, releases the active native wait.
    c = pc.begin_auth_flow(config)
    await open_polls(relay, 2)
    task = asyncio.create_task(c.wait_for_approval())
    for _ in range(300):
        try:
            c.save()
        except pc.PubkyCoreError.State:
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("wait did not start")
    task.cancel()
    try:
        await asyncio.wait_for(task, 3)
    except asyncio.CancelledError:
        pass
    else:
        raise AssertionError("cancelled task succeeded")
    await open_polls(relay, 1)

    b.cancel()
    await open_polls(relay, 0)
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
    relay = Relay()
    if sys.argv[1:]:
        subprocess.run([*sys.argv[1:], relay.url], timeout=30, check=True)
    else:
        asyncio.run(check(relay))
