import threading
import time


class _Slot:
    def __init__(self):
        self.answer = None


class PromptBroker:
    """Lets a background thread ask the user a question without fighting the menu for stdin.

    The menu reads its commands with read_line(). While the menu is waiting at its prompt,
    a pending question takes the next line the user types instead of the menu.
    """

    def __init__(self):
        self._cv = threading.Condition()
        self._asking = threading.Lock()
        self._idle = False
        self._prompt = ""
        self._pending = None
        self._closed = False

    def read_line(self, prompt):
        """Used by the menu in place of input(). Returns None if the line answered a question."""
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
        """Ask one question. Returns the stripped answer, or None on timeout or shutdown.

        validate(answer) returns an error message to ask again, or None if the answer is fine.
        """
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
        """Print a message from a background thread and redraw the menu prompt."""
        with self._cv:
            print("\n" + message, flush=True)
            if self._idle:
                print(self._prompt, end="", flush=True)

    def close(self):
        with self._cv:
            self._closed = True
            self._cv.notify_all()
