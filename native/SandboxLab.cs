// Disposable AppContainer feasibility lab. Not used by the production engine.
using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.ComponentModel;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

internal static class SandboxLab {
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength=65536 };
    const string Prefix = "AntiCyberVirus.Lab.";
    [StructLayout(LayoutKind.Sequential)] struct SecurityCapabilities { public IntPtr Sid, Capabilities; public uint Count, Reserved; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct StartupInfo {
        public uint cb; public string reserved, desktop, title; public uint x,y,xSize,ySize,xChars,yChars,fill,flags;
        public ushort show,reservedSize; public IntPtr reservedBytes,input,output,error;
    }
    [StructLayout(LayoutKind.Sequential)] struct StartupInfoEx { public StartupInfo Info; public IntPtr Attributes; }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr Process, Thread; public uint Pid, Tid; }
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits {
        public long ProcessTime, JobTime; public uint Flags; public UIntPtr Minimum, Maximum; public uint ActiveProcesses;
        public UIntPtr Affinity; public uint Priority, Scheduling;
    }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters { public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes; }
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits { public BasicLimits Basic; public IoCounters Io; public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory; }
    [DllImport("userenv.dll", CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name, string display, string description, IntPtr capabilities, uint count, out IntPtr sid);
    [DllImport("userenv.dll", CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcess(string application, StringBuilder command, IntPtr processSecurity, IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment, string directory, ref StartupInfoEx startup, out ProcessInfo process);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int info, ref ExtendedLimits limits, uint length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateJobObject(IntPtr job, uint code);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr token, int information, IntPtr data, int size, out int needed);
    static void Check(bool value, string operation = "Win32 call") { if (!value) throw new Win32Exception(Marshal.GetLastWin32Error(), operation); }
    static string Quote(string value) { if (value.IndexOf('"') >= 0 || value.EndsWith("\\")) throw new InvalidDataException("Invalid argument."); return "\"" + value + "\""; }
    static string ValidateRoot(string value) {
        string root = Path.GetFullPath(value).TrimEnd('\\');
        if (!Path.IsPathRooted(value) || root.StartsWith("\\\\") || !String.Equals(Path.GetDirectoryName(root), Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) || !Regex.IsMatch(Path.GetFileName(root), "^acv-appcontainer-lab-[A-Za-z0-9]+$")) throw new InvalidDataException("Only a disposable lab directory is accepted.");
        foreach (string name in new [] { "", "run", "readonly", "writable", "private" }) {
            if ((File.GetAttributes(Path.Combine(root, name)) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Lab links are forbidden.");
        }
        return root;
    }
    static void Grant(string directory, SecurityIdentifier sid, FileSystemRights rights, bool inherit) {
        var acl = Directory.GetAccessControl(directory);
        acl.AddAccessRule(new FileSystemAccessRule(sid, rights, inherit ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        Directory.SetAccessControl(directory, acl);
    }
    static void LowLabel(string directory) {
        using (var child = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "icacls.exe"), Quote(directory) + " /setintegritylevel \"(OI)(CI)L\"") { UseShellExecute=false, CreateNoWindow=true, RedirectStandardOutput=true, RedirectStandardError=true })) {
            string output = child.StandardOutput.ReadToEnd(), error = child.StandardError.ReadToEnd();
            if (!child.WaitForExit(10000) || child.ExitCode != 0) throw new InvalidOperationException("Cannot set the disposable work directory integrity label. " + output + error);
        }
    }
    static int TokenInteger(IntPtr token, int kind) {
        int needed; GetTokenInformation(token, kind, IntPtr.Zero, 0, out needed);
        if (needed < 4 || needed > 65536) throw new InvalidOperationException("Invalid token information length.");
        IntPtr data = Marshal.AllocHGlobal(needed);
        try { Check(GetTokenInformation(token, kind, data, needed, out needed)); return Marshal.ReadInt32(data); }
        finally { Marshal.FreeHGlobal(data); }
    }
    static object Probe(string root, int port) {
        IntPtr token; Check(OpenProcessToken(GetCurrentProcess(), 8, out token));
        bool appContainer; int capabilities;
        try { appContainer = TokenInteger(token, 29) == 1; capabilities = TokenInteger(token, 30); } finally { CloseHandle(token); }
        if (!appContainer || capabilities != 0) throw new InvalidOperationException("The process does not have the requested AppContainer token.");
        var limits = EngineIsolation.Apply();
        bool allowedRead = File.ReadAllText(Path.Combine(root, "readonly", "fixture.txt")) == "benign-read-fixture";
        bool privateReadDenied = false, readOnlyWriteDenied = false;
        try { File.ReadAllText(Path.Combine(root, "private", "fixture.txt")); } catch (UnauthorizedAccessException) { privateReadDenied = true; }
        try { File.WriteAllText(Path.Combine(root, "readonly", "fixture.txt"), "unexpected-write"); } catch (UnauthorizedAccessException) { readOnlyWriteDenied = true; }
        string writable = Path.Combine(root, "writable", "probe.txt"); File.WriteAllText(writable, "benign-write-fixture");
        bool allowedWrite = File.ReadAllText(writable) == "benign-write-fixture";
        int networkError = 0; bool networkTimeout = false;
        using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)) {
            try {
                IAsyncResult connect = socket.BeginConnect(IPAddress.Loopback, port, null, null);
                try { if (!connect.AsyncWaitHandle.WaitOne(2000)) networkTimeout = true; else socket.EndConnect(connect); }
                finally { connect.AsyncWaitHandle.Close(); }
            } catch (SocketException error) { networkError = error.NativeErrorCode; }
        }
        // A dropped loopback SYN may time out instead of returning an access error.
        // Use a documentation-only address to separately require an explicit egress denial.
        int egressError = 0; bool egressTimeout = false;
        using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)) {
            try {
                IAsyncResult connect = socket.BeginConnect(IPAddress.Parse("192.0.2.1"), 9, null, null);
                try { if (!connect.AsyncWaitHandle.WaitOne(2000)) egressTimeout = true; else socket.EndConnect(connect); }
                finally { connect.AsyncWaitHandle.Close(); }
            } catch (SocketException error) { egressError = error.NativeErrorCode; }
        }
        bool childProcessBlocked = EngineIsolation.ProbeChildLimit();
        bool passed = allowedRead && allowedWrite && privateReadDenied && readOnlyWriteDenied && egressError == 10013 && (networkError == 10013 || networkTimeout) && childProcessBlocked;
        return new { passed=passed, appContainer=appContainer, capabilities=capabilities, allowedRead=allowedRead, allowedWrite=allowedWrite, privateReadDenied=privateReadDenied, readOnlyWriteDenied=readOnlyWriteDenied, egressDenied=egressError==10013, egressError=egressError, egressTimeout=egressTimeout, loopbackError=networkError, loopbackTimeout=networkTimeout, childProcessBlocked=childProcessBlocked, limits=limits };
    }
    static void CleanupProfile(string root) {
        string marker = Path.Combine(root, "profile-name.txt"); if (!File.Exists(marker)) return;
        string name = File.ReadAllText(marker);
        if (!Regex.IsMatch(name, "^AntiCyberVirus\\.Lab\\.[a-f0-9]{32}$")) throw new InvalidDataException("Invalid lab profile marker.");
        Marshal.ThrowExceptionForHR(DeleteAppContainerProfile(name)); File.Delete(marker);
    }
    static uint RunChild(string executable, string arguments, string work, IntPtr attributes, IntPtr environment, IntPtr job, uint timeout) {
        var process = new ProcessInfo();
        try {
            var start = new StartupInfoEx { Attributes=attributes }; start.Info.cb = (uint)Marshal.SizeOf(typeof(StartupInfoEx));
            Check(CreateProcess(executable, new StringBuilder(Quote(executable) + " " + arguments), IntPtr.Zero, IntPtr.Zero, false, 0x80000 | 0x400 | 0x4 | 0x8000000, environment, work, ref start, out process), "Create AppContainer process");
            Check(AssignProcessToJobObject(job, process.Process), "Assign lab lifetime job");
            if (ResumeThread(process.Thread) == 0xffffffff) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (WaitForSingleObject(process.Process, timeout) != 0) throw new TimeoutException("AppContainer child did not finish.");
            uint exit; Check(GetExitCodeProcess(process.Process, out exit)); return exit;
        } finally {
            if (process.Process != IntPtr.Zero) { TerminateProcess(process.Process, 1); WaitForSingleObject(process.Process, 5000); CloseHandle(process.Process); }
            if (process.Thread != IntPtr.Zero) CloseHandle(process.Thread);
        }
    }
    static object Launch(string root, bool withClamAV) {
        string name = Prefix + Guid.NewGuid().ToString("N");
        IntPtr sid = IntPtr.Zero, attributes = IntPtr.Zero, value = IntPtr.Zero, environment = IntPtr.Zero, job = IntPtr.Zero;
        bool initialized = false, created = false;
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try {
            // Positive network control: a refused connection must not masquerade as isolation.
            using (var control = new TcpClient()) { control.Connect(IPAddress.Loopback, port); }
            File.WriteAllText(Path.Combine(root, "profile-name.txt"), name);
            Marshal.ThrowExceptionForHR(CreateAppContainerProfile(name, name, "Disposable AntiCyberVirus isolation test", IntPtr.Zero, 0, out sid)); created = true;
            var identity = new SecurityIdentifier(sid);
            Grant(root, identity, FileSystemRights.ReadAndExecute, false);
            Grant(Path.Combine(root, "run"), identity, FileSystemRights.ReadAndExecute, true);
            Grant(Path.Combine(root, "readonly"), identity, FileSystemRights.ReadAndExecute, true);
            Grant(Path.Combine(root, "writable"), identity, FileSystemRights.Modify, true);
            LowLabel(Path.Combine(root, "writable"));
            IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
            attributes = Marshal.AllocHGlobal(size); Check(InitializeProcThreadAttributeList(attributes, 1, 0, ref size)); initialized = true;
            var security = new SecurityCapabilities { Sid=sid, Capabilities=IntPtr.Zero, Count=0, Reserved=0 };
            value = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecurityCapabilities))); Marshal.StructureToPtr(security, value, false);
            Check(UpdateProcThreadAttribute(attributes, 0, new IntPtr(0x20009), value, new IntPtr(Marshal.SizeOf(typeof(SecurityCapabilities))), IntPtr.Zero, IntPtr.Zero));
            string work = Path.Combine(root, "writable"), system = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            // No inherited user secrets or tool/library overrides in the lab process environment.
            var variables = new SortedDictionary<string,string>(StringComparer.OrdinalIgnoreCase) { { "SystemRoot", system }, { "WINDIR", system }, { "PATH", Environment.SystemDirectory }, { "TEMP", work }, { "TMP", work }, { "APPDATA", work }, { "LOCALAPPDATA", work }, { "USERPROFILE", work } };
            var block = new StringBuilder(); foreach (var variable in variables) block.Append(variable.Key).Append('=').Append(variable.Value).Append('\0'); block.Append('\0');
            environment = Marshal.StringToHGlobalUni(block.ToString());
            job = CreateJobObject(IntPtr.Zero, null); Check(job != IntPtr.Zero);
            var jobLimits = new ExtendedLimits(); jobLimits.Basic.Flags=0x2000;
            Check(SetInformationJobObject(job, 9, ref jobLimits, (uint)Marshal.SizeOf(typeof(ExtendedLimits))), "Set lab lifetime job limits");
            string executable = Path.Combine(root, "run", "Probe.exe");
            uint exit = RunChild(executable, "--probe " + Quote(root) + " " + port, work, attributes, environment, job, 30000);
            string report = Path.Combine(work, "report.json");
            if (!File.Exists(report)) throw new InvalidOperationException("AppContainer process exited without a report (code " + exit + ").");
            if (new FileInfo(report).Length > 65536) throw new InvalidDataException("Probe report too large.");
            var result = Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(report));
            if (exit != 0 || !result.ContainsKey("passed") || !Object.Equals(result["passed"], true)) throw new InvalidOperationException("Isolation probe failed: " + Json.Serialize(result));
            if (withClamAV) {
                string output = Path.Combine(work, "clamav.jsonl"), engineTemp = Path.Combine(work, "engine"); Directory.CreateDirectory(engineTemp);
                string input = Path.Combine(root, "readonly", "fixture.txt"), expected;
                using (var hash = System.Security.Cryptography.SHA256.Create()) using (var file = File.OpenRead(input)) expected=BitConverter.ToString(hash.ComputeHash(file)).Replace("-", "").ToLowerInvariant();
                string arguments = "--lab-scan " + Quote(Path.Combine(root,"run","runtime")) + " " + Quote(Path.Combine(root,"readonly","database")) + " " + Quote(engineTemp) + " " + Quote(input) + " " + Quote(output) + " " + expected;
                uint engineExit = RunChild(Path.Combine(root,"run","LabClamWorker.exe"), arguments, work, attributes, environment, job, 180000);
                if (!File.Exists(output) || new FileInfo(output).Length > 65536) throw new InvalidOperationException("Missing or oversized isolated ClamAV report (code " + engineExit + ").");
                var messages = new List<object>(); foreach (string line in File.ReadAllLines(output)) if (line.Length > 0) messages.Add(Json.DeserializeObject(line));
                result["clamav"] = new { exitCode=engineExit, expectedSha256=expected, messages=messages };
            }
            return result;
        } finally {
            if (job != IntPtr.Zero) { TerminateJobObject(job, 1); CloseHandle(job); }
            listener.Stop();
            if (initialized) DeleteProcThreadAttributeList(attributes); if (attributes != IntPtr.Zero) Marshal.FreeHGlobal(attributes);
            if (value != IntPtr.Zero) Marshal.FreeHGlobal(value); if (environment != IntPtr.Zero) Marshal.FreeHGlobal(environment); if (sid != IntPtr.Zero) FreeSid(sid);
            if (created) CleanupProfile(root);
        }
    }
    public static int Main(string[] args) {
        string probeReport = null;
        try {
            if (args.Length < 2) throw new InvalidDataException("Expected explicit lab mode and disposable directory.");
            if (args[0] == "--probe" && args.Length == 3) {
                string probeRoot = Path.GetFullPath(args[1]).TrimEnd('\\');
                if (!Regex.IsMatch(Path.GetFileName(probeRoot), "^acv-appcontainer-lab-[A-Za-z0-9]+$") || !String.Equals(AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'), Path.Combine(probeRoot, "run"), StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Probe must execute from its disposable run directory.");
                probeReport = Path.Combine(probeRoot, "writable", "report.json");
                object result = Probe(probeRoot, Int32.Parse(args[2])); File.WriteAllText(Path.Combine(probeRoot, "writable", "report.json"), Json.Serialize(result)); return 0;
            }
            string root = ValidateRoot(args[1]);
            if (args[0] == "--cleanup" && args.Length == 2) { CleanupProfile(root); return 0; }
            if ((args[0] != "--launch" && args[0] != "--launch-clamav") || args.Length != 2) throw new InvalidDataException("Unsupported lab mode.");
            object report = Launch(root, args[0] == "--launch-clamav"); Console.WriteLine(Json.Serialize(new { laboratory=true, profileRemoved=!File.Exists(Path.Combine(root,"profile-name.txt")), result=report })); return 0;
        } catch (Exception error) {
            if (probeReport != null) { try { File.WriteAllText(probeReport, Json.Serialize(new { passed=false, error=error.ToString() })); } catch {} }
            Console.Error.WriteLine(error.ToString()); return 1;
        }
    }
}
