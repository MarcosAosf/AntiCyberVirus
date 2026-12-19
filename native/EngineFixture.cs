// Benign integration fixture. Never included in desktop builds.
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Web.Script.Serialization;

internal static class EngineFixture {
    static readonly JavaScriptSerializer Json=new JavaScriptSerializer();
    static void Emit(object data) { Console.WriteLine(Json.Serialize(data)); Console.Out.Flush(); }
    public static int Main(string[] args) {
        try {
            if (args.Length==2 && args[0]=="--cleanup-sandbox") { SandboxLauncher.Cleanup(args[1],false); return 0; }
            if (args.Length==3 && args[0]=="--sandbox") return SandboxLauncher.Launch(args[1],Int32.Parse(args[2]));
            if (args.Length!=5 || args[0]!="--contained") throw new InvalidDataException("AppContainer launcher required.");
            Console.InputEncoding=new UTF8Encoding(false,true); Console.OutputEncoding=new UTF8Encoding(false);
            string input=args[4],root=Path.GetDirectoryName(input); SandboxLauncher.ValidateContained(input);
            var isolation=EngineIsolation.Apply(true); bool privateDenied=false,writeDenied=false;
            try { File.ReadAllText(Path.Combine(root,"session.json")); } catch (UnauthorizedAccessException) { privateDenied=true; }
            try { File.WriteAllText(Path.Combine(args[2],"should-not-write.txt"),"fixture"); } catch (UnauthorizedAccessException) { writeDenied=true; }
            File.WriteAllText(Path.Combine(args[3],"fixture-write.txt"),"allowed");
            Emit(new {type="ready",protocol=1,engine="ClamAV",version="1.5.5",signatures=1,isolation=isolation,privateReadDenied=privateDenied,databaseWriteDenied=writeDenied,environmentClean=Environment.GetEnvironmentVariable("ANTICYBERVIRUS_TEST_SECRET")==null,databaseTag=File.ReadAllText(Path.Combine(args[2],"daily.cvd")),childProcessBlocked=EngineIsolation.ProbeChildLimit()});
            string line;
            while ((line=Console.ReadLine())!=null) {
                var message=Json.Deserialize<Dictionary<string,object>>(line); string file=(string)message["path"],content=File.ReadAllText(file);
                if (content=="ACV_TEST_CRASH") Environment.Exit(7);
                if (content=="ACV_TEST_DELAY") System.Threading.Thread.Sleep(30000);
                string hash; using (var sha=SHA256.Create()) hash=BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(file))).Replace("-","").ToLowerInvariant();
                Emit(new {type="result",id=message["id"],status="no_detection",sha256=hash,bytes=new FileInfo(file).Length});
            }
            return 0;
        } catch (Exception error) { Emit(new {type="fatal",error=error.ToString()}); return 1; }
    }
}
