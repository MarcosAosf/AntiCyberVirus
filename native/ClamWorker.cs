// Private, serial stdio worker for the pinned ClamAV 1.5.5 Windows x64 ABI.
// No network listener, file execution or remediation is exposed by this process.
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
using System.Security.Cryptography;

internal static class ClamWorker {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern IntPtr LoadLibraryEx(string file, IntPtr reserved, uint flags);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool SetDefaultDllDirectories(uint flags);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern IntPtr AddDllDirectory(string directory);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi, ExactSpelling=true)]
    static extern IntPtr GetProcAddress(IntPtr library, string name);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Init(uint flags);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate IntPtr EngineNew();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int EngineFree(IntPtr engine);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int EngineNumber(IntPtr engine, int field, long value);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int EngineString(IntPtr engine, int field, byte[] value);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Load(byte[] directory, IntPtr engine, out uint signatures, uint flags);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Compile(IntPtr engine);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate IntPtr Version();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate IntPtr ErrorText(int code);
    [StructLayout(LayoutKind.Sequential)] struct Options { public uint general, parse, heuristic, mail, dev; }
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Scan(byte[] file, out IntPtr name, out uint scanned, IntPtr engine, ref Options options);

    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 12 };
#if SANDBOX_LAB
    static string LabOutput, LabInput, LabExpected; static bool LabSent;
#endif
    static T Bind<T>(IntPtr library, string name) where T : class {
        IntPtr address = GetProcAddress(library, name);
        if (address == IntPtr.Zero) throw new InvalidOperationException("Missing native export: " + name);
        return (T)(object)Marshal.GetDelegateForFunctionPointer(address, typeof(T));
    }
    static byte[] Utf8(string value) { return Encoding.UTF8.GetBytes(value + "\0"); }
    static string Text(IntPtr value) {
        if (value == IntPtr.Zero) return "";
        var bytes = new List<byte>();
        for (int i = 0; i < 4096; i++) { byte b = Marshal.ReadByte(value, i); if (b == 0) break; bytes.Add(b); }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }
    static void Emit(object value) {
#if SANDBOX_LAB
        if (LabOutput != null) { File.AppendAllText(LabOutput, Json.Serialize(value) + "\n"); return; }
#endif
        Console.Out.WriteLine(Json.Serialize(value)); Console.Out.Flush();
    }
    static void Check(int code, ErrorText error) { if (code != 0) throw new InvalidOperationException(Text(error(code))); }
    static string ReadMessage() {
#if SANDBOX_LAB
        if (LabInput != null) { if (LabSent) return null; LabSent = true; return Json.Serialize(new { id="sandbox-lab", path=LabInput, expectedSha256=LabExpected }); }
#endif
        var line = new StringBuilder(); int next;
        while ((next = Console.In.Read()) >= 0) {
            if (next == '\n') return line.ToString().TrimEnd('\r');
            if (line.Length >= 65536) throw new InvalidDataException("Protocol message too large.");
            line.Append((char)next);
        }
        return line.Length == 0 ? null : line.ToString();
    }
    static string AbsoluteDirectory(string value) {
        string full = Path.GetFullPath(value);
        if (!Path.IsPathRooted(value) || full.StartsWith("\\\\") || !Directory.Exists(full)) throw new InvalidDataException("Local directory required.");
        return full;
    }
    public static int Main(string[] args) {
        IntPtr engine = IntPtr.Zero; EngineFree free = null;
        try {
            if (args.Length==2 && args[0]=="--cleanup-sandbox") { SandboxLauncher.Cleanup(args[1],false); return 0; }
            if (args.Length==3 && args[0]=="--sandbox") return SandboxLauncher.Launch(args[1],Int32.Parse(args[2]));
            string inputRoot=null;
            if (args.Length==5 && args[0]=="--contained") { inputRoot=AbsoluteDirectory(args[4]); SandboxLauncher.ValidateContained(inputRoot); args=new [] {args[1],args[2],args[3]}; }
#if SANDBOX_LAB
            if (args.Length == 7 && args[0] == "--lab-scan") {
                LabOutput=args[5]; LabInput=args[4]; LabExpected=args[6]; args=new [] { args[1], args[2], args[3] };
                if (!EngineIsolation.IsAppContainer()) throw new InvalidOperationException("The laboratory worker requires an AppContainer token.");
                inputRoot=Path.GetDirectoryName(Path.GetFullPath(LabInput));
            }
            if (LabOutput == null) {
#endif
                Console.InputEncoding = new UTF8Encoding(false, true); Console.OutputEncoding = new UTF8Encoding(false);
#if SANDBOX_LAB
            }
#endif
            if (args.Length == 1 && args[0] == "--probe-limits") { var policy=EngineIsolation.Apply(); Emit(new { type="probe", policy=policy, childProcessBlocked=EngineIsolation.ProbeChildLimit() }); return 0; }
            if (args.Length != 3 || inputRoot==null) throw new InvalidDataException("Expected runtime through the AppContainer launcher.");
            var isolation = EngineIsolation.Apply(true);
            string runtime = AbsoluteDirectory(args[0]), database = AbsoluteDirectory(args[1]), temporary = AbsoluteDirectory(args[2]);
            if (!SetDefaultDllDirectories(0x800 | 0x400) || AddDllDirectory(runtime) == IntPtr.Zero) throw new InvalidOperationException("Unable to restrict native library search.");
            IntPtr library = LoadLibraryEx(Path.Combine(runtime, "libclamav.dll"), IntPtr.Zero, 0x100 | 0x800 | 0x400);
            if (library == IntPtr.Zero) throw new InvalidOperationException("Unable to load libclamav: " + Marshal.GetLastWin32Error());
            string version = Text(Bind<Version>(library, "cl_retver")());
            if (version != "1.5.5") throw new InvalidOperationException("Unsupported native ABI: " + version);
            var error = Bind<ErrorText>(library, "cl_strerror");
            Check(Bind<Init>(library, "cl_init")(0), error);
            engine = Bind<EngineNew>(library, "cl_engine_new")();
            free = Bind<EngineFree>(library, "cl_engine_free");
            if (engine == IntPtr.Zero) throw new OutOfMemoryException("Unable to create ClamAV engine.");
            var number = Bind<EngineNumber>(library, "cl_engine_set_num");
            Check(number(engine, 0, 256L * 1024 * 1024), error); // max scan size
            Check(number(engine, 1, 100L * 1024 * 1024), error); // max file size
            Check(number(engine, 2, 16), error); Check(number(engine, 3, 10000), error);
            Check(number(engine, 31, 120000), error); // max scan time (pinned ABI)
            Check(Bind<EngineString>(library, "cl_engine_set_str")(engine, 13, Utf8(temporary)), error);
            Check(Bind<EngineString>(library, "cl_engine_set_str")(engine, 37, Utf8(Path.Combine(runtime, "certs"))), error);
            uint signatures;
            Check(Bind<Load>(library, "cl_load")(Utf8(database), engine, out signatures, 0x2 | 0x8 | 0x2000 | 0x1000), error);
            Check(Bind<Compile>(library, "cl_engine_compile")(engine), error);
            var scan = Bind<Scan>(library, "cl_scanfile");
            Emit(new { type="ready", protocol=1, engine="ClamAV", version=version, signatures=signatures, isolation=isolation });
            string line;
            while ((line = ReadMessage()) != null) {
                string id = null;
                try {
                    var message = Json.Deserialize<Dictionary<string, object>>(line);
                    object value;
                    if (!message.TryGetValue("id", out value) || !(value is string) || ((string)value).Length > 64) throw new InvalidDataException("Invalid request id.");
                    id = (string)value;
                    if (!message.TryGetValue("path", out value) || !(value is string)) throw new InvalidDataException("Expected file path.");
                    string file = (string)value;
                    if (file.Length > 32700 || file.IndexOf('\0') >= 0 || !Path.IsPathRooted(file) || file.StartsWith("\\\\")) throw new InvalidDataException("Expected local absolute file path.");
                    if (!Path.GetFullPath(file).StartsWith(inputRoot.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Only private input snapshots are accepted.");
                    FileAttributes attrs = File.GetAttributes(file);
                    if ((attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) throw new InvalidDataException("Regular file required.");
                    // Deny concurrent writes/deletes until the hash and native scan finish.
                    using (var locked = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                        string digest;
                        using (var sha = SHA256.Create()) digest = BitConverter.ToString(sha.ComputeHash(locked)).Replace("-", "").ToLowerInvariant();
                        if (message.TryGetValue("expectedSha256", out value) && !String.Equals(value as string, digest, StringComparison.Ordinal)) {
                            Emit(new { type="result", id=id, status="scan_error", error="File changed since static analysis.", sha256=digest });
                            continue;
                        }
                        var options = new Options { general=0x4, parse=0x1fff, heuristic=0x4 | 0x40 | 0x80 };
                        IntPtr name; uint scanned;
                        int code = scan(Utf8(file), out name, out scanned, engine, ref options);
                        string label = Text(name);
                        bool limited = label.StartsWith("Heuristics.Limits.Exceeded", StringComparison.Ordinal) || label.StartsWith("Heuristics.Encrypted", StringComparison.Ordinal);
                        Emit(new { type="result", id=id, code=code, status=limited ? "partial" : code==0 ? "no_detection" : code==1 ? "detection" : "scan_error", label=label, error=code>1 ? Text(error(code)) : null, sha256=digest, bytes=locked.Length });
                    }
                } catch (Exception failure) { Emit(new { type="result", id=id, status="scan_error", error=failure.Message }); }
            }
            return 0;
        } catch (Exception failure) { Emit(new { type="fatal", error=failure.Message }); return 1; }
        finally { if (engine != IntPtr.Zero && free != null) free(engine); }
    }
}
