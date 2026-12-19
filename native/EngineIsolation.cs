using System;
using System.Diagnostics;
using System.ComponentModel;
using System.Runtime.InteropServices;

// Process-local resource boundaries. This is not an AppContainer or kernel driver.
internal static class EngineIsolation {
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits {
        public BasicLimits BasicLimitInformation; public IoCounters IoInfo;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }
    [StructLayout(LayoutKind.Sequential)] struct CpuLimit { public uint ControlFlags, CpuRate; }
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int info, ref ExtendedLimits limits, uint length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int info, ref CpuLimit limits, uint length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr token, int information, out int data, int size, out int needed);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    internal static bool IsAppContainer() {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 8, out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            int value, needed;
            if (!GetTokenInformation(token, 29, out value, 4, out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return value == 1;
        } finally { CloseHandle(token); }
    }
    static IntPtr job;
    internal static object Apply() {
        job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to create engine resource boundary.");
        var limits = new ExtendedLimits();
        limits.BasicLimitInformation.LimitFlags = 0x2000 | 0x100 | 0x8 | 0x20; // kill on close, process memory, active processes, priority
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.BasicLimitInformation.PriorityClass = 0x4000; // below normal
        limits.ProcessMemoryLimit = new UIntPtr(2UL * 1024 * 1024 * 1024);
        if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimits)))) throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to enforce engine memory/process limits.");
        var cpu = new CpuLimit { ControlFlags = 0x1 | 0x4, CpuRate = 2500 }; // 25% of total CPU capacity
        if (!SetInformationJobObject(job, 15, ref cpu, (uint)Marshal.SizeOf(typeof(CpuLimit)))) throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to enforce engine CPU budget.");
        if (!AssignProcessToJobObject(job, GetCurrentProcess())) throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to apply engine process boundary.");
        // The handle intentionally lives until process exit. Closing it early would terminate this process.
        return new { mode="job-limits", memoryMiB=2048, cpuPercent=25, activeProcesses=1, priority="below-normal", appContainer=IsAppContainer(), networkIsolated=false };
    }
    internal static bool ProbeChildLimit() {
        try {
            var start = new ProcessStartInfo(System.IO.Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /c exit 0") { UseShellExecute=false, CreateNoWindow=true };
            using (var child = Process.Start(start)) { child.WaitForExit(); return child.ExitCode != 0; }
        } catch (Win32Exception error) { return error.NativeErrorCode == 1816 || error.NativeErrorCode == 5; }
    }
}
