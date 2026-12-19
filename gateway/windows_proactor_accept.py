"""Keep a Windows gateway listener open when a client goes away before it is accepted.

CPython's proactor ``_start_serving`` closes the listening socket on any ``OSError`` from an
accept. A client that resets while it waits in the listen queue fails the next accept with
WinError 64 (``ERROR_NETNAME_DELETED``), and ``getpeername()`` in ``finish_accept`` can fail with
WinError 10014. Either one closes the gateway API port while the process keeps running and
``gateway ensure`` keeps reporting it ready, so Desktop's dials are refused until a restart.

``hermes serve`` runs on a selector loop (#120164); the gateway needs the proactor for
subprocesses. The guard wraps the proactor's ``accept`` rather than ``_start_serving``, so a
CPython that already handles the reset (gh-93821) keeps its own serving loop.
"""

from __future__ import annotations

import asyncio
from asyncio.proactor_events import BaseProactorEventLoop
import logging

logger = logging.getLogger(__name__)

# ERROR_NETNAME_DELETED, WSAECONNRESET, and WSAEFAULT from getpeername after AcceptEx.
_DROPPED_PEER_WINERRORS = frozenset({64, 10054, 10014})


def dropped_peer(exc: BaseException) -> bool:
    """True when an accept failed because its client went away, not because the listener did."""
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError)):
        return True
    return getattr(exc, "winerror", None) in _DROPPED_PEER_WINERRORS


class GuardedAccept:
    """A proactor ``accept(listener)`` whose future completes with a connection, accepting again
    past clients that went away; any other failure, and cancellation, pass through unchanged."""

    def __init__(self, loop: asyncio.AbstractEventLoop, accept):
        self._loop = loop
        self._accept = accept

    def _issue_accept(self, listener):
        try:
            return self._accept(listener)
        except OSError as exc:
            # AcceptEx can report a peer reset before it returns a future. Only
            # completion-time WSAEFAULT can come from getpeername, not submission.
            if not dropped_peer(exc) or getattr(exc, "winerror", None) == 10014:
                raise
            failed = self._loop.create_future()
            # The accept frame holds its unused socket; a retry needs only the error.
            failed.set_exception(exc.with_traceback(None))
            return failed

    def __call__(self, listener):
        outer = self._loop.create_future()
        pending = self._issue_accept(listener)

        def settle(inner):
            nonlocal pending
            if outer.done():
                # Shutdown won the race. Nobody will take ownership of this connection.
                if not inner.cancelled() and inner.exception() is None:
                    conn, _ = inner.result()
                    conn.close()
                return
            if inner.cancelled():
                outer.cancel()
                return
            exc = inner.exception()
            if exc is None:
                outer.set_result(inner.result())
                return
            if not dropped_peer(exc):
                outer.set_exception(exc)
                return
            logger.warning("A client went away before the gateway accepted it (%s); still listening", exc)
            try:
                pending = self._issue_accept(listener)
            except OSError as rearm_exc:
                outer.set_exception(rearm_exc)
                return
            pending.add_done_callback(settle)

        def cancel_pending(done):
            if done.cancelled():
                pending.cancel()

        pending.add_done_callback(settle)
        outer.add_done_callback(cancel_pending)
        return outer


def install_proactor_accept_guard(loop: asyncio.AbstractEventLoop) -> None:
    """Guard accept and local WebSocket teardown once on this proactor loop."""
    if not isinstance(loop, BaseProactorEventLoop):
        return
    proactor = getattr(loop, "_proactor", None)
    if proactor is None:
        return
    accept = getattr(proactor, "accept", None)
    if not callable(accept) or isinstance(accept, GuardedAccept):
        return
    proactor.accept = GuardedAccept(loop, accept)
    _install_ws_cleanup(loop)


def _finish_ws_cleanup(loop, context):
    """Complete CPython's interrupted shutdown only after a local WS close frame."""
    exc = context.get("exception")
    if not isinstance(exc, ConnectionResetError) or getattr(exc, "winerror", None) != 10054:
        return False
    if exc.__context__ is not None:
        return False
    from asyncio import proactor_events
    import linecache

    method = getattr(getattr(proactor_events, "_ProactorBasePipeTransport", None), "_call_connection_lost", None)
    callback = getattr(context.get("handle"), "_callback", None)
    if method is None or getattr(callback, "__func__", None) is not method:
        return False
    transport = callback.__self__
    if not isinstance(transport, proactor_events._ProactorSocketTransport) or transport._loop is not loop:
        return False
    tb = exc.__traceback__
    while tb is not None and tb.tb_frame.f_code is not method.__code__:
        tb = tb.tb_next
    if tb is None or tb.tb_frame.f_locals.get("self") is not transport:
        return False
    # Never treat protocol.connection_lost() failures as socket teardown.
    if linecache.getline(method.__code__.co_filename, tb.tb_lineno).strip() != "self._sock.shutdown(socket.SHUT_RDWR)":
        return False
    # Older asyncio servers use a counter and _detach() without a transport.
    server = getattr(transport, "_server", None)
    if server is not None and not hasattr(server, "_clients"):
        return False
    if not transport.is_closing() or getattr(transport, "_called_connection_lost", True) or transport._sock is None:
        return False
    peer = transport.get_extra_info("peername")
    protocol = transport.get_protocol()
    scope = getattr(protocol, "scope", None)
    if not peer or peer[0] not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return False
    if not isinstance(scope, dict) or scope.get("type") != "websocket" or scope.get("path") != "/api/ws":
        return False
    close = getattr(getattr(protocol, "conn", protocol), "close_rcvd", None)
    if getattr(close, "code", None) not in (1000, 1001, 1005):
        return False
    # connection_lost has already run. Finish the remaining steps exactly once.
    transport._sock.close()
    transport._sock = None
    if server is not None:
        server._detach(transport)
        transport._server = None
    transport._called_connection_lost = True
    logger.debug("Completed local WebSocket cleanup after peer reset (10054)")
    return True


def _install_ws_cleanup(loop):
    previous = loop.get_exception_handler()

    def handler(current, context):
        if _finish_ws_cleanup(current, context):
            return
        if previous is not None:
            previous(current, context)
        else:
            current.default_exception_handler(context)

    loop.set_exception_handler(handler)
