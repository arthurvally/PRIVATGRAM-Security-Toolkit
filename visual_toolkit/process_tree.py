"""Cancellation of the private worker tree, not other user processes.

On Windows, assign the worker to a non-inheritable kill-on-close Job Object
before allowing it to run the SDK. Assignment failure is fail-closed.
"""
import os
import signal


class ProcessTree:
    def __init__(self, process):
        self.process = process
        self.handle = None
        if os.name == "nt":
            self._assign_windows()

    def _assign_windows(self):
        import ctypes as c
        from ctypes import wintypes as w
        kernel = c.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.argtypes = (w.LPVOID, w.LPCWSTR)
        kernel.CreateJobObjectW.restype = w.HANDLE
        kernel.SetInformationJobObject.argtypes = (w.HANDLE, c.c_int, w.LPVOID, w.DWORD)
        kernel.SetInformationJobObject.restype = w.BOOL
        kernel.AssignProcessToJobObject.argtypes = (w.HANDLE, w.HANDLE)
        kernel.AssignProcessToJobObject.restype = w.BOOL
        kernel.TerminateJobObject.argtypes = (w.HANDLE, w.UINT)
        kernel.TerminateJobObject.restype = w.BOOL
        kernel.CloseHandle.argtypes = (w.HANDLE,)
        kernel.CloseHandle.restype = w.BOOL

        class Basic(c.Structure):
            _fields_ = [("PerProcessUserTimeLimit", c.c_longlong), ("PerJobUserTimeLimit", c.c_longlong),
                        ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", c.c_size_t),
                        ("MaximumWorkingSetSize", c.c_size_t), ("ActiveProcessLimit", w.DWORD),
                        ("Affinity", c.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]

        class Io(c.Structure):
            _fields_ = [(name, c.c_ulonglong) for name in
                        ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                         "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class Extended(c.Structure):
            _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", Io),
                        ("ProcessMemoryLimit", c.c_size_t), ("JobMemoryLimit", c.c_size_t),
                        ("PeakProcessMemoryUsed", c.c_size_t), ("PeakJobMemoryUsed", c.c_size_t)]

        handle = kernel.CreateJobObjectW(None, None)
        if not handle:
            raise OSError(c.get_last_error(), "cannot create private worker job")
        info = Extended()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(handle, 9, c.byref(info), c.sizeof(info)):
            error = c.get_last_error()
            kernel.CloseHandle(handle)
            raise OSError(error, "cannot configure private worker job")
        if not kernel.AssignProcessToJobObject(handle, w.HANDLE(int(self.process._handle))):
            error = c.get_last_error()
            kernel.CloseHandle(handle)
            raise OSError(error, "cannot assign private worker job")
        self.handle = handle
        self.kernel = kernel

    def kill(self):
        if os.name == "nt":
            if self.handle is not None and not self.kernel.TerminateJobObject(self.handle, 1):
                # Kill-on-close is also a termination path.
                self.close()
        else:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def close(self):
        if self.handle is not None:
            self.kernel.CloseHandle(self.handle)
            self.handle = None
