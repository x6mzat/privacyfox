using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

class TeeWriter : TextWriter {
    TextWriter a;
    TextWriter b;
    public TeeWriter(TextWriter a, TextWriter b) { this.a = a; this.b = b; }
    public override Encoding Encoding { get { return Encoding.UTF8; } }
    public override void WriteLine(string value) {
        try { a.WriteLine(value); } catch { }
        try { b.WriteLine(value); b.Flush(); } catch { }
    }
    public override void Write(string value) {
        try { a.Write(value); } catch { }
        try { b.Write(value); b.Flush(); } catch { }
    }
}

class PrivacyFoxWfpEnforcer {
    const uint RPC_C_AUTHN_WINNT = 10;
    const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    const uint FWP_ACTION_BLOCK = 0x00000001 | 0x00001000;  // FWP_ACTION_BLOCK | FWP_ACTION_FLAG_TERMINATING
    const uint FWP_ACTION_PERMIT = 0x00000002 | 0x00001000; // FWP_ACTION_PERMIT | FWP_ACTION_FLAG_TERMINATING
    const uint FWP_UINT64 = 4;  // FWP_DATA_TYPE: FWP_UINT64
    const uint FWP_UINT32 = 3;
    const uint FWP_UINT16 = 2;
    const uint FWP_UINT8 = 1;
    const uint FWP_EMPTY = 0;
    const uint FWP_BYTE_ARRAY16_TYPE = 11;
    const uint FWP_BYTE_BLOB_TYPE = 12;
    const uint FWP_MATCH_EQUAL = 0;

    static Guid ProviderKey = new Guid("d6f5d8b1-7d6a-4c8e-8d33-8d9d2c5b1001");
    static Guid SublayerKey = new Guid("d6f5d8b1-7d6a-4c8e-8d33-8d9d2c5b1002");
    static Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    static Guid FWPM_CONDITION_ALE_APP_ID = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    static Guid FWPM_CONDITION_IP_REMOTE_PORT = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    static Guid FWPM_CONDITION_FLAGS = new Guid("632ce23b-5167-435c-86d7-e903684aa65c");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FWPM_DISPLAY_DATA0 {
        [MarshalAs(UnmanagedType.LPWStr)] public string name;
        [MarshalAs(UnmanagedType.LPWStr)] public string description;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FWPM_SESSION0 {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public string username;
        public int kernelMode;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FWPM_PROVIDER0 {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerData;
        public string serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FWP_BYTE_BLOB { public uint size; public IntPtr data; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FWPM_SUBLAYER0 {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey; // GUID*
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Explicit)]
    struct FWP_VALUE0_UNION {
        [FieldOffset(0)] public byte uint8;
        [FieldOffset(0)] public ushort uint16;
        [FieldOffset(0)] public uint uint32;
        [FieldOffset(0)] public IntPtr uint64;   // pointer to UINT64
        [FieldOffset(0)] public sbyte int8;
        [FieldOffset(0)] public short int16;
        [FieldOffset(0)] public int int32;
        [FieldOffset(0)] public IntPtr int64;    // pointer to INT64
        [FieldOffset(0)] public float float32;
        [FieldOffset(0)] public IntPtr double64; // pointer to double
        [FieldOffset(0)] public IntPtr byteArray16;
        [FieldOffset(0)] public IntPtr byteBlob;
        [FieldOffset(0)] public IntPtr sid;
        [FieldOffset(0)] public IntPtr sd;
        [FieldOffset(0)] public IntPtr tokenInformation;
        [FieldOffset(0)] public IntPtr tokenAccessInformation;
        [FieldOffset(0)] public IntPtr unicodeString;
        [FieldOffset(0)] public IntPtr byteArray6;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FWP_VALUE0 { public uint type; public FWP_VALUE0_UNION value; }

    [StructLayout(LayoutKind.Explicit)]
    struct FWP_COND_VALUE_UNION {
        [FieldOffset(0)] public byte uint8;
        [FieldOffset(0)] public ushort uint16;
        [FieldOffset(0)] public uint uint32;
        [FieldOffset(0)] public ulong uint64;
        [FieldOffset(0)] public IntPtr byteArray16;
        [FieldOffset(0)] public IntPtr byteBlob;
        [FieldOffset(0)] public IntPtr sid;
        [FieldOffset(0)] public IntPtr sd;
        [FieldOffset(0)] public IntPtr tokenInformation;
        [FieldOffset(0)] public IntPtr tokenAccessInformation;
        [FieldOffset(0)] public IntPtr unicodeString;
        [FieldOffset(0)] public IntPtr rangeValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FWP_CONDITION_VALUE0 { public uint type; public FWP_COND_VALUE_UNION value; }

    [StructLayout(LayoutKind.Sequential)]
    struct FWPM_FILTER_CONDITION0 {
        public Guid fieldKey;
        public uint matchType;
        public FWP_CONDITION_VALUE0 conditionValue;
    }

    // type (4) + GUID filterType/calloutKey (16) = 20 bytes.
    // Next field in FWPM_FILTER0 is 8-byte aligned, so marshaler pads to 24 there.
    [StructLayout(LayoutKind.Sequential)]
    struct FWPM_ACTION0 {
        public uint type;
        public Guid filterType;
    }

    // NOTE: union at providerContextKey is 16 bytes (GUID). rawContext is 8 bytes within same union.
    [StructLayout(LayoutKind.Explicit)]
    struct FWPM_FILTER0_UNION {
        [FieldOffset(0)] public ulong rawContext;
        [FieldOffset(0)] public Guid providerContextKey;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FWPM_FILTER0 {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;        // GUID*
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;    // FWPM_FILTER_CONDITION0*
        public FWPM_ACTION0 action;
        public FWPM_FILTER0_UNION context;
        public IntPtr reserved;           // GUID*
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity, ref FWPM_SESSION0 session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
    [DllImport("fwpuclnt.dll")]
    static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    static IntPtr engine = IntPtr.Zero;
    static IntPtr appIdBlobPtr = IntPtr.Zero;
    static volatile bool running = true;
    static string hostsOriginal = null;
    static bool hostsModified = false;
    static readonly object hostsLock = new object();
    static string policiesBackup = null;
    static bool policiesExisted = false;
    static bool policiesInstalled = false;
    static readonly object policiesLock = new object();
    static string appPathGlobal = null;
    static Mutex singleInstanceMutex = null;
    static string statusPath = null;
    static readonly object statusLock = new object();
    static string sessionId = Guid.NewGuid().ToString("n");

    const string HostsBegin = "# BEGIN privacyfox-wfp";
    const string HostsEnd = "# END privacyfox-wfp";

    static bool IsAdmin() {
        try { return new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }

    static int Main(string[] args) {
        string app = null;
        string policies = null;
        string logPath = null;
        var allow = new List<string>();
        var hosts = new List<string>();
        for (int i = 0; i < args.Length; i++) {
            if (args[i] == "--app" && i + 1 < args.Length) app = Path.GetFullPath(args[++i]);
            else if (args[i] == "--allow" && i + 1 < args.Length) allow.AddRange(args[++i].Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries));
            else if (args[i] == "--hosts" && i + 1 < args.Length) hosts.AddRange(args[++i].Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries));
            else if (args[i] == "--policies" && i + 1 < args.Length) policies = Path.GetFullPath(args[++i]);
            else if (args[i] == "--log" && i + 1 < args.Length) logPath = Path.GetFullPath(args[++i]);
            else if (args[i] == "--status" && i + 1 < args.Length) statusPath = Path.GetFullPath(args[++i]);
        }

        StreamWriter logWriter = null;
        if (!string.IsNullOrEmpty(logPath)) {
            try {
                string logDir = Path.GetDirectoryName(logPath);
                if (!string.IsNullOrEmpty(logDir)) Directory.CreateDirectory(logDir);
                logWriter = new StreamWriter(logPath, false, new UTF8Encoding(false)) { AutoFlush = true };
                Console.SetOut(new TeeWriter(Console.Out, logWriter));
                Console.SetError(new TeeWriter(Console.Error, logWriter));
            } catch (Exception ex) {
                Console.Error.WriteLine("LOG_OPEN_FAILED: " + ex.Message);
            }
        }

        bool isAdmin = IsAdmin();
        Console.WriteLine("INFO admin=" + isAdmin);
        Console.WriteLine("INFO pid=" + Process.GetCurrentProcess().Id);
        Console.WriteLine("INFO session=" + sessionId);
        if (!isAdmin) {
            Console.Error.WriteLine("ADMIN_REQUIRED: run PrivacyFoxWfpEnforcer.exe as Administrator (elevated). Refusing to continue without WFP privileges.");
            if (logWriter != null) { try { logWriter.Dispose(); } catch { } }
            return 5;
        }
        if (string.IsNullOrEmpty(app) || !File.Exists(app)) {
            Console.Error.WriteLine("Usage: PrivacyFoxWfpEnforcer.exe --app <firefox.exe> --allow ip:port,... [--hosts host=ip,...] [--policies policies.json] [--log path] [--status path]");
            if (logWriter != null) { try { logWriter.Dispose(); } catch { } }
            return 2;
        }

        bool createdNew = false;
        try {
            singleInstanceMutex = new Mutex(true, @"Local\PrivacyFox.WfpEnforcer", out createdNew);
        } catch (Exception ex) {
            Console.Error.WriteLine("MUTEX_ERROR: " + ex.Message);
            if (logWriter != null) { try { logWriter.Dispose(); } catch { } }
            return 1;
        }
        if (!createdNew) {
            Console.Error.WriteLine("ALREADY_RUNNING: another PrivacyFox WFP enforcer instance is active. Refusing to install overlapping filters.");
            if (logWriter != null) { try { logWriter.Dispose(); } catch { } }
            return 3;
        }

        appPathGlobal = app;
        Console.CancelKeyPress += (s, e) => { e.Cancel = true; running = false; };
        WriteStatus("starting", "initializing");
        string finalStatus = "cleaned";
        string finalMessage = "filters removed and temporary state cleaned";
        try {
            string err = Install(app, allow.ToArray(), hosts.ToArray(), policies);
            if (err != "OK") {
                Console.Error.WriteLine(err);
                finalStatus = "error";
                finalMessage = err;
                WriteStatus(finalStatus, finalMessage);
                Console.Out.Flush(); if (logWriter != null) logWriter.Flush();
                return 1;
            }
            Console.WriteLine("READY");
            Console.WriteLine("APP=" + app);
            Console.WriteLine("ALLOW=" + string.Join(",", allow.ToArray()));
            Console.WriteLine("HOSTS=" + hosts.Count);
            Console.WriteLine("POLICIES=" + (policies ?? ""));
            WriteStatus("ready", "WFP filters active for target app");
            Console.Out.Flush();
            while (running) {
                Thread.Sleep(250);
                if (engine == IntPtr.Zero) {
                    Console.Error.WriteLine("ENGINE_LOST: WFP engine handle is not active");
                    finalStatus = "error";
                    finalMessage = "WFP engine handle lost";
                    WriteStatus(finalStatus, finalMessage);
                    return 1;
                }
            }
            WriteStatus("stopping", "shutdown requested");
            return 0;
        }
        finally {
            Cleanup();
            Console.WriteLine("CLEANED");
            WriteStatus(finalStatus, finalMessage);
            Console.Out.Flush();
            if (logWriter != null) { try { logWriter.Dispose(); } catch { } }
            try { if (singleInstanceMutex != null) { singleInstanceMutex.ReleaseMutex(); singleInstanceMutex.Dispose(); } } catch { }
        }
    }

    static string Install(string appPath, string[] allow, string[] hosts, string policiesPath) {
        string hostsErr = InstallHosts(hosts);
        if (hostsErr != "OK") return hostsErr;
        string polErr = InstallPolicies(policiesPath);
        if (polErr != "OK") return polErr;

        var session = new FWPM_SESSION0();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData = new FWPM_DISPLAY_DATA0 { name = "privacyfox", description = "privacyfox dynamic WFP session" };
        uint r = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out engine);
        if (r != 0) return "FwpmEngineOpen0 failed: 0x" + r.ToString("x8");

        var provider = new FWPM_PROVIDER0();
        provider.providerKey = ProviderKey;
        provider.displayData = new FWPM_DISPLAY_DATA0 { name = "privacyfox-provider", description = "privacyfox" };
        r = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
        if (r != 0 && r != 0x80320009) return "FwpmProviderAdd0 failed: 0x" + r.ToString("x8");

        var sub = new FWPM_SUBLAYER0();
        sub.subLayerKey = SublayerKey;
        sub.displayData = new FWPM_DISPLAY_DATA0 { name = "privacyfox-sublayer", description = "privacyfox" };
        sub.weight = 0x4000;
        r = FwpmSubLayerAdd0(engine, ref sub, IntPtr.Zero);
        if (r != 0 && r != 0x80320009) return "FwpmSubLayerAdd0 failed: 0x" + r.ToString("x8");

        r = FwpmGetAppIdFromFileName0(appPath, out appIdBlobPtr);
        if (r != 0) return "FwpmGetAppIdFromFileName0 failed: 0x" + r.ToString("x8");

        // Install filters atomically so we never leave a partial allow/block policy.
        r = FwpmTransactionBegin0(engine, 0);
        if (r != 0) return "FwpmTransactionBegin0 failed: 0x" + r.ToString("x8");
        bool committed = false;
        try {
            string e;
            // Allow localhost for Firefox internal IPC (narrow: 127.0.0.1 / ::1 only).
            e = AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, "127.0.0.1", 0, false, "allow loopback v4 127.0.0.1", 0x3000);
            if (e != null) return e;
            e = AddFilterV6Loopback(FWP_ACTION_PERMIT, "allow loopback v6 ::1", 0x3000);
            if (e != null) return e;

            foreach (var item in allow) {
                var s = (item ?? "").Trim();
                if (s.Length == 0) continue;
                int idx = s.LastIndexOf(':');
                if (idx <= 0) continue;
                string ip = s.Substring(0, idx).Trim();
                ushort port;
                if (!ushort.TryParse(s.Substring(idx + 1).Trim(), out port)) return "Invalid allowlist entry: " + s;
                if (!IsIpv4(ip)) return "Invalid allowlist IPv4: " + s;
                e = AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, ip, port, false, "allow " + ip + ":" + port, 0x2000);
                if (e != null) return e;
            }

            // Default block for this app (DNS included because no DNS endpoint is allowlisted)
            e = AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, null, 0, false, "block v4 app", 0x1000);
            if (e != null) return e;
            e = AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK, null, 0, false, "block v6 app", 0x1000);
            if (e != null) return e;

            r = FwpmTransactionCommit0(engine);
            if (r != 0) return "FwpmTransactionCommit0 failed: 0x" + r.ToString("x8");
            committed = true;
            return "OK";
        } finally {
            if (!committed) {
                try { FwpmTransactionAbort0(engine); } catch { }
            }
        }
    }

    static string InstallHosts(string[] entries) {
        // Always clean stale block from a previous crashed/killed run.
        TryRemoveStaleBlock();
        if (entries == null || entries.Length == 0) return "OK";
        var mappings = new List<string>();
        foreach (var raw in entries) {
            var s = (raw ?? "").Trim();
            if (s.Length == 0) continue;
            int eq = s.IndexOf('=');
            if (eq <= 0 || eq == s.Length - 1) return "Invalid hosts mapping: " + s;
            string host = s.Substring(0, eq).Trim().ToLowerInvariant();
            string ip = s.Substring(eq + 1).Trim();
            if (!IsSafeHost(host) || !IsIpv4(ip)) return "Invalid hosts mapping: " + s;
            mappings.Add(ip + " " + host);
        }
        if (mappings.Count == 0) return "OK";
        try {
            lock (hostsLock) {
                string path = GetHostsPath();
                hostsOriginal = File.ReadAllText(path, Encoding.UTF8);
                string cleaned = RemoveBlock(hostsOriginal);
                var sb = new StringBuilder();
                sb.Append(cleaned);
                if (!cleaned.EndsWith("\n")) sb.Append("\r\n");
                sb.AppendLine(HostsBegin);
                foreach (var line in mappings) sb.AppendLine(line);
                sb.AppendLine(HostsEnd);
                File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
                hostsModified = true;
            }
            FlushDns();
            Console.WriteLine("HOSTS_OK " + mappings.Count);
            return "OK";
        }
        catch (Exception ex) {
            return "Failed to install pinned hosts: " + ex.Message;
        }
    }

    static void CleanupHosts() {
        try {
            lock (hostsLock) {
                if (!hostsModified) {
                    // Still remove stale block from a crashed previous run.
                    TryRemoveStaleBlock();
                    return;
                }
                string path = GetHostsPath();
                string current = File.ReadAllText(path, Encoding.UTF8);
                string cleaned = RemoveBlock(current);
                File.WriteAllText(path, cleaned, new UTF8Encoding(false));
                hostsModified = false;
                hostsOriginal = null;
            }
            FlushDns();
            Console.WriteLine("HOSTS_CLEANED");
        }
        catch (Exception ex) {
            Console.Error.WriteLine("HOSTS_CLEANUP_FAILED: " + ex.Message);
        }
    }

    static void TryRemoveStaleBlock() {
        try {
            string path = GetHostsPath();
            if (!File.Exists(path)) return;
            string current = File.ReadAllText(path, Encoding.UTF8);
            if (current.IndexOf(HostsBegin, StringComparison.Ordinal) < 0) return;
            string cleaned = RemoveBlock(current);
            File.WriteAllText(path, cleaned, new UTF8Encoding(false));
            FlushDns();
            Console.WriteLine("HOSTS_STALE_CLEANED");
        }
        catch { }
    }

    static string RemoveBlock(string text) {
        if (text == null) return "";
        int start = text.IndexOf(HostsBegin, StringComparison.Ordinal);
        if (start < 0) return text;
        int end = text.IndexOf(HostsEnd, start, StringComparison.Ordinal);
        if (end < 0) return text.Substring(0, start);
        end += HostsEnd.Length;
        // also remove trailing newline after block
        if (end < text.Length && text[end] == '\r') end++;
        if (end < text.Length && text[end] == '\n') end++;
        return text.Remove(start, end - start);
    }

    static string GetHostsPath() {
        string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
        return Path.Combine(sys, @"drivers\etc\hosts");
    }

    static void FlushDns() {
        try {
            var psi = new ProcessStartInfo("ipconfig.exe", "/flushdns");
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (var p = Process.Start(psi)) {
                if (p != null) p.WaitForExit(15000);
            }
        }
        catch { }
    }

    static void MakeWritable(string path) {
        try {
            if (!string.IsNullOrEmpty(path) && File.Exists(path)) {
                var attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReadOnly) != 0) {
                    File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
                }
            }
        } catch { }
    }

    static void DeleteFileIfExists(string path) {
        try {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
            MakeWritable(path);
            File.Delete(path);
        } catch { }
    }

    static void CopyOverwrite(string source, string target) {
        MakeWritable(target);
        File.Copy(source, target, true);
        MakeWritable(target);
    }

    static string InstallPolicies(string sourcePath) {
        if (string.IsNullOrEmpty(sourcePath)) return "OK";
        try {
            if (!File.Exists(sourcePath)) return "Policies file not found: " + sourcePath;
            lock (policiesLock) {
                string target = GetPoliciesPath();
                string dir = Path.GetDirectoryName(target);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                // Recover stale marker from a previous crashed run before installing.
                TryRecoverStalePolicies(target);

                policiesExisted = File.Exists(target);
                policiesBackup = policiesExisted
                    ? target + ".privacyfox-backup-" + Process.GetCurrentProcess().Id
                    : null;
                string marker = target + ".privacyfox-marker";
                if (policiesExisted) {
                    MakeWritable(target);
                    File.Copy(target, policiesBackup, true);
                }
                File.WriteAllText(marker, policiesBackup ?? "NONE", new UTF8Encoding(false));
                CopyOverwrite(sourcePath, target);
                policiesInstalled = true;
            }
            Console.WriteLine("POLICIES_OK " + GetPoliciesPath());
            return "OK";
        }
        catch (Exception ex) {
            return "Failed to install Firefox policies: " + ex.Message;
        }
    }

    static void WriteStatus(string state, string message) {
        try {
            lock (statusLock) {
                if (string.IsNullOrEmpty(statusPath)) return;
                string dir = Path.GetDirectoryName(statusPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                string tmp = statusPath + ".tmp";
                var sb = new StringBuilder();
                sb.AppendLine("state=" + (state ?? ""));
                sb.AppendLine("message=" + (message ?? ""));
                sb.AppendLine("pid=" + Process.GetCurrentProcess().Id);
                sb.AppendLine("session=" + sessionId);
                sb.AppendLine("app=" + (appPathGlobal ?? ""));
                sb.AppendLine("timestamp_utc=" + DateTime.UtcNow.ToString("o"));
                File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
                try {
                    if (File.Exists(statusPath)) File.Delete(statusPath);
                } catch { }
                File.Move(tmp, statusPath);
            }
        } catch (Exception ex) {
            try { Console.Error.WriteLine("STATUS_WRITE_FAILED: " + ex.Message); } catch { }
        }
    }

    static void CleanupPolicies() {
        try {
            lock (policiesLock) {
                string target = GetPoliciesPath();
                string marker = target + ".privacyfox-marker";
                if (!policiesInstalled && !File.Exists(marker)) return;

                string backup = policiesBackup;
                bool existed = policiesExisted;
                if (File.Exists(marker)) {
                    try {
                        var m = (File.ReadAllText(marker, Encoding.UTF8) ?? "").Trim();
                        if (m == "NONE") { existed = false; backup = null; }
                        else if (m.Length > 0) { existed = true; backup = m; }
                    } catch { }
                }

                if (existed && !string.IsNullOrEmpty(backup) && File.Exists(backup)) {
                    CopyOverwrite(backup, target);
                    DeleteFileIfExists(backup);
                }
                else if (!existed && File.Exists(target)) {
                    // Only delete if it looks like our managed session file.
                    try {
                        var txt = File.ReadAllText(target, Encoding.UTF8);
                        if (txt.IndexOf("privacyfox", StringComparison.OrdinalIgnoreCase) >= 0)
                            DeleteFileIfExists(target);
                    } catch { }
                }
                DeleteFileIfExists(marker);
                if (!string.IsNullOrEmpty(policiesBackup) && File.Exists(policiesBackup)) {
                    DeleteFileIfExists(policiesBackup);
                }
                policiesInstalled = false;
                policiesExisted = false;
                policiesBackup = null;
            }
            Console.WriteLine("POLICIES_CLEANED");
        }
        catch (Exception ex) {
            Console.Error.WriteLine("POLICIES_CLEANUP_FAILED: " + ex.Message);
        }
    }

    static void TryRecoverStalePolicies(string target) {
        try {
            string marker = target + ".privacyfox-marker";
            if (!File.Exists(marker)) return;
            string m = (File.ReadAllText(marker, Encoding.UTF8) ?? "").Trim();
            if (m == "NONE") {
                if (File.Exists(target)) {
                    var txt = File.ReadAllText(target, Encoding.UTF8);
                    if (txt.IndexOf("privacyfox", StringComparison.OrdinalIgnoreCase) >= 0)
                        DeleteFileIfExists(target);
                }
            }
            else if (m.Length > 0 && File.Exists(m)) {
                CopyOverwrite(m, target);
                DeleteFileIfExists(m);
            }
            DeleteFileIfExists(marker);
            Console.WriteLine("POLICIES_STALE_RECOVERED");
        }
        catch (Exception ex) {
            Console.Error.WriteLine("POLICIES_STALE_RECOVERY_FAILED: " + ex.Message);
        }
    }

    static string GetPoliciesPath() {
        // Firefox reads <install-dir>\distribution\policies.json on Windows.
        // Prefer the directory containing the launched firefox.exe.
        try {
            if (!string.IsNullOrEmpty(appPathGlobal)) {
                string exeDir = Path.GetDirectoryName(appPathGlobal);
                if (!string.IsNullOrEmpty(exeDir)) {
                    return Path.Combine(exeDir, @"distribution\policies.json");
                }
            }
        } catch { }
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        return Path.Combine(pf, @"Mozilla Firefox\distribution\policies.json");
    }

    static bool IsSafeHost(string host) {
        if (string.IsNullOrEmpty(host) || host.Length > 253) return false;
        foreach (char c in host) {
            if (!(char.IsLetterOrDigit(c) || c == '-' || c == '.')) return false;
        }
        return host.IndexOf("..", StringComparison.Ordinal) < 0 && !host.StartsWith(".") && !host.EndsWith(".");
    }

    static bool IsIpv4(string ip) {
        var p = (ip ?? "").Split('.');
        if (p.Length != 4) return false;
        for (int i = 0; i < 4; i++) {
            byte b;
            if (!byte.TryParse(p[i], out b)) return false;
            if (p[i].Length > 1 && p[i][0] == '0') return false; // reject ambiguous
        }
        return true;
    }

    static string AddFilterV6Loopback(uint actionType, string name, ulong weight) {
        // Minimal ::1 allow using a 16-byte remote address condition.
        var conds = new List<FWPM_FILTER_CONDITION0>();

        var c0 = new FWPM_FILTER_CONDITION0();
        c0.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c0.matchType = FWP_MATCH_EQUAL;
        c0.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c0.conditionValue.value.byteBlob = appIdBlobPtr;
        conds.Add(c0);

        IntPtr ipBuf = Marshal.AllocHGlobal(16);
        try {
            for (int i = 0; i < 16; i++) Marshal.WriteByte(ipBuf, i, 0);
            Marshal.WriteByte(ipBuf, 15, 1); // ::1

            var c1 = new FWPM_FILTER_CONDITION0();
            c1.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c1.matchType = FWP_MATCH_EQUAL;
            c1.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            c1.conditionValue.value.byteArray16 = ipBuf;
            conds.Add(c1);

            int sz = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
            IntPtr arr = Marshal.AllocHGlobal(sz * conds.Count);
            try {
                for (int i = 0; i < conds.Count; i++) Marshal.StructureToPtr(conds[i], arr + (i * sz), false);
                var f = new FWPM_FILTER0();
                f.displayData = new FWPM_DISPLAY_DATA0 { name = name, description = "privacyfox" };
                f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
                f.subLayerKey = SublayerKey;
                f.weight.type = FWP_EMPTY;
                f.numFilterConditions = (uint)conds.Count;
                f.filterCondition = arr;
                f.action.type = actionType;
                ulong id;
                uint r = FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id);
                if (r != 0) return "FwpmFilterAdd0(" + name + ") failed: 0x" + r.ToString("x8");
                Console.WriteLine("FILTER_OK " + name + " id=" + id);
                return null;
            }
            finally {
                for (int i = 0; i < conds.Count; i++) Marshal.DestroyStructure(arr + (i * sz), typeof(FWPM_FILTER_CONDITION0));
                Marshal.FreeHGlobal(arr);
            }
        }
        finally {
            Marshal.FreeHGlobal(ipBuf);
        }
    }

    static string AddFilter(Guid layer, uint actionType, string ip, ushort port, bool loopbackOnly, string name, ulong weight) {
        var conds = new List<FWPM_FILTER_CONDITION0>();

        // Match only this app.
        var c0 = new FWPM_FILTER_CONDITION0();
        c0.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c0.matchType = FWP_MATCH_EQUAL;
        c0.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c0.conditionValue.value.byteBlob = appIdBlobPtr; // pointer to FWP_BYTE_BLOB
        conds.Add(c0);

        if (loopbackOnly) {
            // Intentionally unused: loopback flag condition not reliable across systems.
        }

        if (!string.IsNullOrEmpty(ip)) {
            uint ipNum = IpToUintBE(ip);
            var c1 = new FWPM_FILTER_CONDITION0();
            c1.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c1.matchType = FWP_MATCH_EQUAL;
            c1.conditionValue.type = FWP_UINT32;
            c1.conditionValue.value.uint32 = ipNum;
            conds.Add(c1);

            if (port > 0) {
                var c2 = new FWPM_FILTER_CONDITION0();
                c2.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                c2.matchType = FWP_MATCH_EQUAL;
                c2.conditionValue.type = FWP_UINT16;
                c2.conditionValue.value.uint16 = port;
                conds.Add(c2);
            }
        }

        int sz = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
        IntPtr arr = Marshal.AllocHGlobal(sz * conds.Count);
        try {
            for (int i = 0; i < conds.Count; i++) {
                Marshal.StructureToPtr(conds[i], arr + (i * sz), false);
            }

            var f = new FWPM_FILTER0();
            f.displayData = new FWPM_DISPLAY_DATA0 { name = name, description = "privacyfox" };
            f.layerKey = layer;
            f.subLayerKey = SublayerKey;
            f.weight.type = FWP_EMPTY; // let BFE assign weight
            f.numFilterConditions = (uint)conds.Count;
            f.filterCondition = arr;
            f.action.type = actionType;

            ulong id;
            uint r = FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id);
            if (r != 0) return "FwpmFilterAdd0(" + name + ") failed: 0x" + r.ToString("x8");
            Console.WriteLine("FILTER_OK " + name + " id=" + id);
            return null;
        }
        finally {
            // Free unmanaged strings/structures we created for conditions.
            for (int i = 0; i < conds.Count; i++) {
                Marshal.DestroyStructure(arr + (i * sz), typeof(FWPM_FILTER_CONDITION0));
            }
            Marshal.FreeHGlobal(arr);
        }
    }

    static uint IpToUintBE(string ip) {
        var p = ip.Split('.');
        return ((uint)byte.Parse(p[0]) << 24) | ((uint)byte.Parse(p[1]) << 16) | ((uint)byte.Parse(p[2]) << 8) | (uint)byte.Parse(p[3]);
    }

    static void Cleanup() {
        if (engine != IntPtr.Zero) {
            try { FwpmEngineClose0(engine); } catch { }
            engine = IntPtr.Zero;
        }
        if (appIdBlobPtr != IntPtr.Zero) {
            try { FwpmFreeMemory0(ref appIdBlobPtr); } catch { }
            appIdBlobPtr = IntPtr.Zero;
        }
        CleanupHosts();
        CleanupPolicies();
        WriteStatus("cleaned", "cleanup complete");
    }
}











