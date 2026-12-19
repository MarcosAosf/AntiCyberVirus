// Medium-integrity guardian; only the parser child enters AppContainer.
using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.ComponentModel;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Web.Script.Serialization;

internal static class SandboxLauncher {
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength=16384 };
    [StructLayout(LayoutKind.Sequential)] struct Capabilities { public IntPtr Sid, Groups; public uint Count, Reserved; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct Startup {
        public uint cb; public string reserved,desktop,title; public uint x,y,width,height,xChars,yChars,fill,flags;
        public ushort show,reservedSize; public IntPtr reservedBytes,input,output,error;
    }
    [StructLayout(LayoutKind.Sequential)] struct StartupEx { public Startup Info; public IntPtr Attributes; }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr Process,Thread; public uint Pid,Tid; }
    [StructLayout(LayoutKind.Sequential)] struct BasicLimits { public long ProcessTime,JobTime; public uint Flags; public UIntPtr Min,Max; public uint Active; public UIntPtr Affinity; public uint Priority,Scheduling; }
    [StructLayout(LayoutKind.Sequential)] struct IoCounters { public ulong A,B,C,D,E,F; }
    [StructLayout(LayoutKind.Sequential)] struct ExtendedLimits { public BasicLimits Basic; public IoCounters Io; public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory; }
    [DllImport("userenv.dll", CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name,string display,string description,IntPtr capabilities,uint count,out IntPtr sid);
    [DllImport("userenv.dll", CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,IntPtr size,IntPtr previous,IntPtr returned);
    [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcess(string application,StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,bool inherit,uint flags,IntPtr environment,string directory,ref StartupEx startup,out ProcessInfo process);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int info,ref ExtendedLimits limits,uint length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr job,uint code);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process,uint code);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetProcessTimes(IntPtr process,out long created,out long exited,out long kernel,out long user);
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
    [DllImport("kernel32.dll")] static extern uint GetFileType(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool DuplicateHandle(IntPtr sourceProcess,IntPtr source,IntPtr targetProcess,out IntPtr target,uint access,bool inherit,uint options);
    static void Check(bool value,string operation) { if (!value) throw new Win32Exception(Marshal.GetLastWin32Error(),operation); }
    static string Quote(string value) { if (value.IndexOf('"') >= 0 || value.EndsWith("\\")) throw new InvalidDataException("Invalid sandbox argument."); return "\""+value+"\""; }
    static void RegularDirectory(string directory) { if (!Directory.Exists(directory) || (File.GetAttributes(directory)&FileAttributes.ReparsePoint)!=0) throw new InvalidDataException("Sandbox directories cannot be redirected."); }
    static string Root(string value) {
        string root=Path.GetFullPath(value).TrimEnd('\\'); Guid id;
        if (!Path.IsPathRooted(value) || root.StartsWith("\\\\") || !Guid.TryParseExact(Path.GetFileName(root),"D",out id) || !String.Equals(Path.GetFileName(Path.GetDirectoryName(root)),"Sessions",StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Invalid sandbox session path.");
        for (string cursor=root; cursor!=null; cursor=Path.GetDirectoryName(cursor)) RegularDirectory(cursor);
        string descriptor=Path.Combine(root,"session.json");
        if (!File.Exists(descriptor) || (File.GetAttributes(descriptor)&FileAttributes.ReparsePoint)!=0 || new FileInfo(descriptor).Length>16384) throw new InvalidDataException("Invalid sandbox session descriptor.");
        var record=Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(descriptor));
        if (!Object.Equals(record["version"],1) || !Object.Equals(record["product"],"AntiCyberVirus") || !Object.Equals(record["session"],Path.GetFileName(root))) throw new InvalidDataException("Unrecognized sandbox session.");
        return root;
    }
    static void Grant(string directory,SecurityIdentifier sid,FileSystemRights rights,bool inherit) {
        RegularDirectory(directory); var acl=Directory.GetAccessControl(directory);
        acl.AddAccessRule(new FileSystemAccessRule(sid,rights,inherit?InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit:InheritanceFlags.None,PropagationFlags.None,AccessControlType.Allow)); Directory.SetAccessControl(directory,acl);
    }
    static void LowLabel(string directory) {
        using (var child=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"icacls.exe"),Quote(directory)+" /setintegritylevel \"(OI)(CI)L\"") { UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true })) {
            child.OutputDataReceived+=(sender,args)=>{}; child.ErrorDataReceived+=(sender,args)=>{}; child.BeginOutputReadLine(); child.BeginErrorReadLine();
            if (!child.WaitForExit(10000)) { child.Kill(); child.WaitForExit(1000); throw new TimeoutException("Cannot label the private sandbox work directory within the time limit."); }
            if (child.ExitCode!=0) throw new InvalidOperationException("Cannot label the private sandbox work directory.");
        }
    }
    internal static void ValidateContained(string input) {
        if (!EngineIsolation.IsAppContainer()) throw new InvalidOperationException("An AppContainer token is required.");
        foreach (int kind in new [] {-10,-11,-12}) if (GetFileType(GetStdHandle(kind))!=3) throw new InvalidOperationException("Private pipe handles are required.");
        RegularDirectory(input);
    }
    internal static void Cleanup(string value,bool own) {
        string root=Root(value),marker=Path.Combine(root,"profile.json"); if (!File.Exists(marker)) return;
        if ((File.GetAttributes(marker)&FileAttributes.ReparsePoint)!=0 || new FileInfo(marker).Length>16384) throw new InvalidDataException("Invalid sandbox profile marker.");
        var record=Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(marker));
        string name="AntiCyberVirus.Engine."+Path.GetFileName(root).Replace("-","");
        if (!Object.Equals(record["name"],name)) throw new InvalidDataException("Profile identity mismatch.");
        int pid=Convert.ToInt32(record["pid"]);
        if (!own) {
            try { using (var process=Process.GetProcessById(pid)) { if (!process.HasExited && process.StartTime.ToUniversalTime().ToString("o")==Convert.ToString(record["startedAt"])) throw new InvalidOperationException("The sandbox guardian is still active."); } }
            catch (ArgumentException) {} // PID no longer exists. Other inspection failures preserve the session.
        }
        int result=DeleteAppContainerProfile(name);
        if (result!=unchecked((int)0x80070002) && result!=unchecked((int)0x80070490)) Marshal.ThrowExceptionForHR(result);
        File.Delete(marker);
    }
    internal static int Launch(string value,int parentPid) {
        string root=Root(value),run=Path.Combine(root,"run"),input=Path.Combine(root,"Input"),database=Path.Combine(root,"Database"),work=Path.Combine(root,"Work");
        foreach (string directory in new [] {run,input,database,work}) RegularDirectory(directory);
        string executable=Path.Combine(run,"AntiCyberVirusClamWorker.exe");
        if (!String.Equals(Path.GetFullPath(System.Reflection.Assembly.GetEntryAssembly().Location),executable,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("The guardian must run from the staged package.");
        string name="AntiCyberVirus.Engine."+Path.GetFileName(root).Replace("-","");
        IntPtr sid=IntPtr.Zero,list=IntPtr.Zero,security=IntPtr.Zero,handles=IntPtr.Zero,environment=IntPtr.Zero,job=IntPtr.Zero,parent=IntPtr.Zero;
        var duplicates=new List<IntPtr>(); var process=new ProcessInfo(); bool initialized=false,profile=false;
        try {
            var owner=Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(Path.Combine(root,"session.json")));
            if (Convert.ToInt32(owner["pid"])!=parentPid) throw new InvalidDataException("Service parent identity mismatch.");
            parent=OpenProcess(0x100000|0x1000,false,parentPid); Check(parent!=IntPtr.Zero,"Open guardian parent");
            long created,exited,kernel,user; Check(GetProcessTimes(parent,out created,out exited,out kernel,out user),"Read service parent identity");
            if (Math.Abs((DateTime.FromFileTimeUtc(created)-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalMilliseconds-Convert.ToDouble(owner["startedAt"]))>10000) throw new InvalidDataException("The service PID was reused.");
            if (WaitForSingleObject(parent,0)!=258) throw new InvalidOperationException("The service parent has exited.");
            using (var current=Process.GetCurrentProcess()) File.WriteAllText(Path.Combine(root,"profile.json"),Json.Serialize(new {name=name,pid=current.Id,startedAt=current.StartTime.ToUniversalTime().ToString("o")}));
            Marshal.ThrowExceptionForHR(CreateAppContainerProfile(name,name,"AntiCyberVirus isolated parser",IntPtr.Zero,0,out sid)); profile=true;
            var identity=new SecurityIdentifier(sid);
            Grant(root,identity,FileSystemRights.ReadAndExecute,false);
            Grant(run,identity,FileSystemRights.ReadAndExecute,true); Grant(input,identity,FileSystemRights.ReadAndExecute,true); Grant(database,identity,FileSystemRights.ReadAndExecute,true);
            Grant(work,identity,FileSystemRights.Modify,true); LowLabel(work);
            if (WaitForSingleObject(parent,0)!=258) throw new InvalidOperationException("The service parent exited during preparation.");
            IntPtr size=IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref size); list=Marshal.AllocHGlobal(size); Check(InitializeProcThreadAttributeList(list,2,0,ref size),"Initialize parser attributes"); initialized=true;
            security=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Capabilities))); Marshal.StructureToPtr(new Capabilities {Sid=sid},security,false);
            Check(UpdateProcThreadAttribute(list,0,new IntPtr(0x20009),security,new IntPtr(Marshal.SizeOf(typeof(Capabilities))),IntPtr.Zero,IntPtr.Zero),"Set AppContainer capabilities");
            foreach (int kind in new [] {-10,-11,-12}) { IntPtr handle; if (GetFileType(GetStdHandle(kind))!=3) throw new InvalidOperationException("The guardian requires redirected private pipes."); Check(DuplicateHandle(GetCurrentProcess(),GetStdHandle(kind),GetCurrentProcess(),out handle,0,true,2),"Duplicate private pipe"); duplicates.Add(handle); }
            handles=Marshal.AllocHGlobal(3*IntPtr.Size); for (int n=0;n<3;n++) Marshal.WriteIntPtr(handles,n*IntPtr.Size,duplicates[n]);
            Check(UpdateProcThreadAttribute(list,0,new IntPtr(0x20002),handles,new IntPtr(3*IntPtr.Size),IntPtr.Zero,IntPtr.Zero),"Restrict inherited handles");
            string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var vars=new SortedDictionary<string,string>(StringComparer.OrdinalIgnoreCase) {{"SystemRoot",windows},{"WINDIR",windows},{"PATH",Environment.SystemDirectory},{"TEMP",work},{"TMP",work},{"APPDATA",work},{"LOCALAPPDATA",work},{"USERPROFILE",work}};
            var block=new StringBuilder(); foreach (var variable in vars) block.Append(variable.Key).Append('=').Append(variable.Value).Append('\0'); block.Append('\0'); environment=Marshal.StringToHGlobalUni(block.ToString());
            job=CreateJobObject(IntPtr.Zero,null); Check(job!=IntPtr.Zero,"Create parser lifetime job"); var limits=new ExtendedLimits(); limits.Basic.Flags=0x2000; Check(SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(typeof(ExtendedLimits))),"Set parser lifetime boundary");
            var start=new StartupEx {Attributes=list}; start.Info.cb=(uint)Marshal.SizeOf(typeof(StartupEx)); start.Info.flags=0x100; start.Info.input=duplicates[0]; start.Info.output=duplicates[1]; start.Info.error=duplicates[2];
            string command=Quote(executable)+" --contained "+Quote(Path.Combine(run,"runtime"))+" "+Quote(database)+" "+Quote(work)+" "+Quote(input);
            Check(CreateProcess(executable,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,true,0x80000|0x400|0x4|0x8000000,environment,work,ref start,out process),"Create isolated parser");
            Check(AssignProcessToJobObject(job,process.Process),"Attach parser lifetime job");
            if (ResumeThread(process.Thread)==0xffffffff) throw new Win32Exception(Marshal.GetLastWin32Error());
            foreach (IntPtr handle in duplicates) CloseHandle(handle); duplicates.Clear();
            for (;;) {
                uint wait=WaitForSingleObject(process.Process,200); if (wait==0) break; if (wait!=258) throw new InvalidOperationException("Cannot observe parser lifetime.");
                if (WaitForSingleObject(parent,0)!=258) throw new InvalidOperationException("The service parent exited; parser terminated.");
            }
            uint exit; Check(GetExitCodeProcess(process.Process,out exit),"Read parser exit"); return unchecked((int)exit);
        } finally {
            if (process.Process!=IntPtr.Zero) { TerminateProcess(process.Process,1); WaitForSingleObject(process.Process,5000); CloseHandle(process.Process); }
            if (process.Thread!=IntPtr.Zero) CloseHandle(process.Thread);
            if (job!=IntPtr.Zero) { TerminateJobObject(job,1); CloseHandle(job); } if (parent!=IntPtr.Zero) CloseHandle(parent);
            foreach (IntPtr handle in duplicates) CloseHandle(handle);
            if (initialized) DeleteProcThreadAttributeList(list); if (list!=IntPtr.Zero) Marshal.FreeHGlobal(list); if (security!=IntPtr.Zero) Marshal.FreeHGlobal(security); if (handles!=IntPtr.Zero) Marshal.FreeHGlobal(handles); if (environment!=IntPtr.Zero) Marshal.FreeHGlobal(environment); if (sid!=IntPtr.Zero) FreeSid(sid);
            if (profile) Cleanup(root,true);
        }
    }
}
