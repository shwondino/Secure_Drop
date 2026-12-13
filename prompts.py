import threading
import time

class _Slot:
    def __init__(self):
        self.answer = None

class PromptBroker:

    def __init__(self):
        self._cv = threading.Condition()
        self._asking = threading.Lock()
        self._idle = False
        self._prompt = ""
        self._pending = None
        self._closed = False

    def read_line(self, prompt):
        with self._cv:
            self._prompt = prompt
            self._idle = True
            self._cv.notify_all()
        try:
            line = input(prompt)
        except BaseException:
            with self._cv:
                self._idle = False
            raise
        with self._cv:
            self._idle = False
            if self._pending is not None and self._pending.answer is None:
                self._pending.answer = line
                self._cv.notify_all()
                return None
        return line

    def ask(self, question, timeout, validate=None):
        deadline = time.monotonic() + timeout
        if not self._asking.acquire(timeout=max(0.0, timeout)):
            return None
        try:
            error = None
            while True:
                slot = _Slot()
                with self._cv:
                    while not self._idle and not self._closed:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return None
                        self._cv.wait(remaining)
                    if self._closed:
                        return None
                    self._pending = slot
                    text = (error + "\n" if error else "") + question
                    print("\n" + text, end="", flush=True)
                    while slot.answer is None and not self._closed:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            self._pending = None
                            return None
                        self._cv.wait(remaining)
                    self._pending = None
                    if slot.answer is None:
                        return None
                answer = slot.answer.strip()
                error = validate(answer) if validate else None
                if error is None:
                    return answer
        finally:
            self._asking.release()

    def notify(self, message):
        with self._cv:
            print("\n" + message, flush=True)
            if self._idle:
                print(self._prompt, end="", flush=True)

    def close(self):
        with self._cv:
            self._closed = True
            self._cv.notify_all()
