import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class _EelStub(types.ModuleType):
    """תחליף ל-eel בבדיקות: כל קריאה לממשק נרשמת ולא עושה כלום."""

    def __init__(self):
        super().__init__('eel')
        self.calls = []

    def expose(self, func):
        return func

    def __getattr__(self, name):
        if name.startswith('__'):
            raise AttributeError(name)

        def record(*args, **kwargs):
            self.calls.append((name, args))
            return lambda *a, **k: None
        return record


sys.modules.setdefault('eel', _EelStub())
