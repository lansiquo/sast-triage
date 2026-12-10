"""Tests never load local credentials or permit outbound HTTP."""
import os
import pytest
os.environ["PRSEC_LOAD_DOTENV"] = "0"
os.environ["GITHUB_WEBHOOK_SECRET"] = "testsecret"
os.environ["GITHUB_WEBHOOK_SECRETS"] = "testsecret"

@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    import requests
    def blocked(*args, **kwargs):
        raise AssertionError("Outbound HTTP is forbidden in tests")
    monkeypatch.setattr(requests.sessions.Session, "request", blocked)


# Seeded generated cases (F-5.6). One case is one `random.Random` seeded from the run's seed, a label and the case
# number, so any case replays alone: FUZZ_SEED=<seed> FUZZ_CASE=<number> python -m pytest tests/test_parser_fuzz.py
import ctypes
import random
import signal
import threading
import time


class FuzzHang(Exception):
    """A generated case ran past its time limit."""


class Fuzz:
    """The seeded cases of one test: `run(label, count, case)` calls case(number, rng) for each, within a time limit.

    A failing assertion, a crash (any other exception) or a hang is re-raised as an AssertionError that names
    the seed and the case number. The test file reads FUZZ_SEED and FUZZ_CASE (see its fuzz fixture) to replay.
    """

    def __init__(self, seed, only=None, seconds=10):
        self.seed, self.only, self.seconds = seed, only, seconds

    def rng(self, label, number):
        return random.Random(f'{self.seed}/{label}/{number}')

    largest = {}      # label -> the most cases any run of it was asked for, for the test that counts them

    def run(self, label, count, case):
        Fuzz.largest[label] = max(Fuzz.largest.get(label, 0), count)
        for number in range(count):
            if self.only is None or self.only == number:
                self.one(label, number, case)

    def one(self, label, number, case):
        """One case, with its time limit enforced two ways: an alarm that interrupts a Python loop, a regular expression or
        a wait (scan_repo's own --timeout replaces that alarm while it runs, so a case that goes through it is not covered
        by it), and a watchdog thread plus a clock check after the case returns, which scan_repo cannot replace."""
        def hang(signum, frame):
            raise FuzzHang(f'no result within {self.seconds} seconds')

        where = f'seed={self.seed} case={number} [{label}]'
        main = threading.get_ident()
        finished = threading.Event()
        expired = []

        def watchdog():
            if not finished.wait(self.seconds):
                expired.append(True)
                ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(main), ctypes.py_object(FuzzHang))

        previous = signal.signal(signal.SIGALRM, hang)
        signal.setitimer(signal.ITIMER_REAL, self.seconds)
        thread = threading.Thread(target=watchdog, daemon=True)
        started = time.monotonic()
        thread.start()
        try:
            case(number, self.rng(label, number))
            if time.monotonic() - started > self.seconds:
                raise FuzzHang(f'no result within {self.seconds} seconds')
        except AssertionError as error:
            raise AssertionError(f'{where}: {error}') from None
        except FuzzHang as error:
            raise AssertionError(f'{where}: hang: {str(error) or f"no result within {self.seconds} seconds"}') from None
        except Exception as error:   # a crash: no parser may raise anything but its own error
            raise AssertionError(f'{where}: crash: {type(error).__name__}: {str(error)[:300]}') from error
        finally:
            finished.set()
            thread.join()
            if expired:      # the exception may be pending still: clear it
                ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(main), None)
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
