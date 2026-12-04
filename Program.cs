// ---------------------------------------------------------------------------
//  WiFiSplit - a tiny tray app for Windows.
//  Sends chosen websites (YouTube, Instagram, Facebook, WhatsApp, ...) through
//  WiFi and leaves everything else on Ethernet.  No third-party software.
//  Written in C# 5 so it builds with the compiler that ships with Windows.
// ---------------------------------------------------------------------------
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace WiFiSplit
{
    // ------------------------------------------------------------------ native
    static class Native
    {
        static Native() { WSAStartup(0x0202, new byte[512]); }

        [StructLayout(LayoutKind.Explicit, Size = 28)]
        public struct SockAddrInet
        {
            [FieldOffset(0)] public ushort Family;       // 2 = IPv4, 23 = IPv6
            [FieldOffset(4)] public uint AddrV4;         // network byte order
            [FieldOffset(8)] public ulong Addr0;         // first 8 bytes of the IPv6 address
            [FieldOffset(16)] public ulong Addr1;        // last 8 bytes
            [FieldOffset(24)] public uint ScopeId;

            public static SockAddrInet FromIP(IPAddress a, uint scope)
            {
                SockAddrInet s = new SockAddrInet();
                byte[] b = a.GetAddressBytes();
                if (b.Length == 4)
                {
                    s.Family = 2;
                    s.AddrV4 = unchecked((uint)(b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)));
                }
                else
                {
                    s.Family = 23;
                    ulong v = 0; for (int i = 7; i >= 0; i--) v = (v << 8) | b[i]; s.Addr0 = v;
                    v = 0; for (int i = 15; i >= 8; i--) v = (v << 8) | b[i]; s.Addr1 = v;
                    s.ScopeId = scope;
                }
                return s;
            }

            public IPAddress ToIP()
            {
                if (Family == 2) return new IPAddress(new byte[] { (byte)AddrV4, (byte)(AddrV4 >> 8), (byte)(AddrV4 >> 16), (byte)(AddrV4 >> 24) });
                if (Family == 23)
                {
                    byte[] b = new byte[16];
                    for (int i = 0; i < 8; i++) b[i] = (byte)(Addr0 >> (8 * i));
                    for (int i = 0; i < 8; i++) b[8 + i] = (byte)(Addr1 >> (8 * i));
                    return new IPAddress(b, ScopeId);
                }
                return null;
            }

            public bool IsDefaultV4 { get { return Family == 2 && AddrV4 == 0; } }
            public bool IsDefaultV6 { get { return Family == 23 && Addr0 == 0 && Addr1 == 0; } }
        }

        [StructLayout(LayoutKind.Explicit, Size = 104)]
        public struct MibIpForwardRow2
        {
            [FieldOffset(0)] public ulong InterfaceLuid;
            [FieldOffset(8)] public uint InterfaceIndex;
            [FieldOffset(12)] public SockAddrInet Prefix;
            [FieldOffset(40)] public byte PrefixLength;
            [FieldOffset(44)] public SockAddrInet NextHop;
            [FieldOffset(72)] public byte SitePrefixLength;
            [FieldOffset(76)] public uint ValidLifetime;
            [FieldOffset(80)] public uint PreferredLifetime;
            [FieldOffset(84)] public uint Metric;
            [FieldOffset(88)] public uint Protocol;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct AddrInfoW
        {
            public int ai_flags, ai_family, ai_socktype, ai_protocol;
            public UIntPtr ai_addrlen;
            public IntPtr ai_canonname, ai_addr, ai_next;
        }

        [DllImport("ws2_32.dll")] static extern int WSAStartup(ushort version, byte[] data);
        [DllImport("ws2_32.dll", CharSet = CharSet.Unicode)] static extern int GetAddrInfoW(string node, string service, ref AddrInfoW hints, out IntPtr result);
        [DllImport("ws2_32.dll")] static extern void FreeAddrInfoW(IntPtr result);
        [DllImport("dnsapi.dll")] static extern int DnsGetCacheDataTable(ref IntPtr firstEntry);
        [DllImport("dnsapi.dll")] static extern void DnsFree(IntPtr data, int freeType);
        [DllImport("kernel32.dll")] static extern IntPtr GetProcessHeap();
        [DllImport("kernel32.dll")] static extern bool HeapFree(IntPtr heap, uint flags, IntPtr memory);
        [DllImport("iphlpapi.dll")] static extern uint GetIpForwardTable2(uint family, out IntPtr table);
        [DllImport("iphlpapi.dll")] static extern void FreeMibTable(IntPtr table);
        [DllImport("iphlpapi.dll")] static extern uint CreateIpForwardEntry2(ref MibIpForwardRow2 row);
        [DllImport("iphlpapi.dll")] static extern uint DeleteIpForwardEntry2(ref MibIpForwardRow2 row);
        [DllImport("iphlpapi.dll")] static extern uint GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr buffer, ref uint size);
        [DllImport("user32.dll")] static extern bool SetProcessDPIAware();

        public static void MakeDpiAware() { try { SetProcessDPIAware(); } catch { } }

        public static string Message(uint errorCode) { return new Win32Exception((int)errorCode).Message; }

        // How to release the memory dnsapi hands us: 0 = HeapFree, 1 = DnsFree(flat), 2 = never free.
        // Decided by the soak test (WiFiSplitTest.exe --soak) and kept fixed afterwards.
        public static int CacheFreeMode = 1;

        // Names currently in the Windows DNS cache (lower-case, A/AAAA records only).
        public static void GetCachedNames(List<string> names) { GetCachedNames(names, CacheFreeMode); }

        public static void GetCachedNames(List<string> names, int freeMode)
        {
            names.Clear();
            IntPtr heap = GetProcessHeap();
            IntPtr p = IntPtr.Zero;
            DnsGetCacheDataTable(ref p);
            int guard = 0;
            while (p != IntPtr.Zero && guard++ < 500000)
            {
                IntPtr next = Marshal.ReadIntPtr(p, 0);
                IntPtr namePtr = Marshal.ReadIntPtr(p, 8);
                ushort type = unchecked((ushort)Marshal.ReadInt16(p, 16));
                if (namePtr != IntPtr.Zero && (type == 1 || type == 28))
                {
                    string n = Marshal.PtrToStringUni(namePtr);
                    if (n != null)
                    {
                        n = n.ToLowerInvariant().TrimEnd('.');
                        if (n.Length > 0 && n.Length < 300) names.Add(n);
                    }
                }
                if (freeMode == 1) { if (namePtr != IntPtr.Zero) DnsFree(namePtr, 0); DnsFree(p, 0); }
                else if (freeMode == 0) { if (namePtr != IntPtr.Zero) HeapFree(heap, 0, namePtr); HeapFree(heap, 0, p); }
                p = next;
            }
        }

        // Addresses for a name, served from the Windows DNS cache when possible.
        public static IPAddress[] Resolve(string name)
        {
            AddrInfoW hints = new AddrInfoW();
            hints.ai_family = 0;          // AF_UNSPEC - we want IPv6 even if WiFi has none
            hints.ai_socktype = 1;        // SOCK_STREAM - one result per address
            IntPtr result;
            if (GetAddrInfoW(name, null, ref hints, out result) != 0) return new IPAddress[0];
            try
            {
                List<IPAddress> list = new List<IPAddress>();
                IntPtr p = result;
                int guard = 0;
                while (p != IntPtr.Zero && guard++ < 1000)
                {
                    AddrInfoW ai = (AddrInfoW)Marshal.PtrToStructure(p, typeof(AddrInfoW));
                    if (ai.ai_addr != IntPtr.Zero)
                    {
                        ushort family = unchecked((ushort)Marshal.ReadInt16(ai.ai_addr, 0));
                        byte[] b;
                        if (family == 2 && ai.ai_addrlen.ToUInt32() >= 16) { b = new byte[4]; Marshal.Copy(new IntPtr(ai.ai_addr.ToInt64() + 4), b, 0, 4); list.Add(new IPAddress(b)); }
                        else if (family == 23 && ai.ai_addrlen.ToUInt32() >= 28) { b = new byte[16]; Marshal.Copy(new IntPtr(ai.ai_addr.ToInt64() + 8), b, 0, 16); list.Add(new IPAddress(b)); }
                    }
                    p = ai.ai_next;
                }
                return list.ToArray();
            }
            finally { FreeAddrInfoW(result); }
        }

        public sealed class AdapterInfo { public uint Index; public int IfType, OperStatus, Metric4, Metric6; public string Name; }

        // All adapters with their per-family interface metrics.  Field offsets verified against
        // Get-NetIPInterface on Windows 11 x64 (Length=448 layout): IfIndex@4, FriendlyName@72,
        // IfType@100, OperStatus@104, IPv4 metric@216, IPv6 metric@220.
        public static List<AdapterInfo> GetAdapters()
        {
            List<AdapterInfo> list = new List<AdapterInfo>();
            uint len = 32768;
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try
            {
                uint st = GetAdaptersAddresses(0, 0x1E, IntPtr.Zero, buf, ref len);
                if (st == 111)
                {
                    Marshal.FreeHGlobal(buf);
                    buf = Marshal.AllocHGlobal((int)len);
                    st = GetAdaptersAddresses(0, 0x1E, IntPtr.Zero, buf, ref len);
                }
                if (st != 0) return null;
                IntPtr p = buf;
                int guard = 0;
                while (p != IntPtr.Zero && guard++ < 200)
                {
                    AdapterInfo a = new AdapterInfo();
                    a.Index = unchecked((uint)Marshal.ReadInt32(p, 4));
                    a.IfType = Marshal.ReadInt32(p, 100);
                    a.OperStatus = Marshal.ReadInt32(p, 104);
                    a.Metric4 = Marshal.ReadInt32(p, 216);
                    a.Metric6 = Marshal.ReadInt32(p, 220);
                    IntPtr namePtr = Marshal.ReadIntPtr(p, 72);
                    a.Name = namePtr == IntPtr.Zero ? "" : Marshal.PtrToStringUni(namePtr);
                    list.Add(a);
                    p = Marshal.ReadIntPtr(p, 8);
                }
                return list;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        // The name of the first wireless adapter (IF_TYPE_IEEE80211 = 71), preferring a connected one.
        public static string DetectWifiAlias()
        {
            List<AdapterInfo> adapters = GetAdapters();
            if (adapters == null) return null;
            string first = null;
            foreach (AdapterInfo a in adapters)
            {
                if (a.IfType != 71) continue;
                if (a.Name == null || a.Name.Length == 0) continue;
                if (a.Name.StartsWith("Local Area Connection*") || a.Name.StartsWith("Microsoft Wi-Fi Direct")) continue;
                if (a.OperStatus == 1) return a.Name;
                if (first == null) first = a.Name;
            }
            return first;
        }

        public static List<MibIpForwardRow2> GetRoutes()
        {
            IntPtr table;
            uint st = GetIpForwardTable2(0, out table);
            if (st != 0) throw new Win32Exception((int)st);
            try
            {
                int n = Marshal.ReadInt32(table, 0);
                int rowSize = Marshal.SizeOf(typeof(MibIpForwardRow2));
                long first = table.ToInt64() + IntPtr.Size;
                List<MibIpForwardRow2> list = new List<MibIpForwardRow2>(n);
                for (int i = 0; i < n; i++)
                    list.Add((MibIpForwardRow2)Marshal.PtrToStructure(new IntPtr(first + i * rowSize), typeof(MibIpForwardRow2)));
                return list;
            }
            finally { FreeMibTable(table); }
        }

        public static uint AddRoute(ref MibIpForwardRow2 row) { return CreateIpForwardEntry2(ref row); }
        public static uint DeleteRoute(ref MibIpForwardRow2 row) { return DeleteIpForwardEntry2(ref row); }

        // Adapter friendly name (e.g. "WiFi") -> interface index.  Works whether the adapter
        // is connected or not, unlike the managed API which only reports indexes for live ones.
        public static uint AliasToIndex(string alias, out uint index)
        {
            index = 0;
            if (string.IsNullOrEmpty(alias)) return 1;
            uint result = 1;
            uint len = 16384;
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try
            {
                uint st = GetAdaptersAddresses(0, 0xF, IntPtr.Zero, buf, ref len);   // skip unicast/anycast/multicast/DNS lists
                if (st == 111)
                {
                    Marshal.FreeHGlobal(buf);
                    buf = Marshal.AllocHGlobal((int)len);
                    st = GetAdaptersAddresses(0, 0xF, IntPtr.Zero, buf, ref len);
                }
                if (st == 0)
                {
                    // IP_ADAPTER_ADDRESSES (x64): Length@0, IfIndex@4, Next@8, AdapterName@16, FriendlyName@24
                    IntPtr p = buf;
                    int guard = 0;
                    while (p != IntPtr.Zero && guard++ < 200)
                    {
                        uint ifIndex = unchecked((uint)Marshal.ReadInt32(p, 4));
                        IntPtr namePtr = Marshal.ReadIntPtr(p, 24);
                        string name = namePtr == IntPtr.Zero ? null : Marshal.PtrToStringUni(namePtr);
                        if (name != null && string.Equals(name, alias, StringComparison.OrdinalIgnoreCase))
                        {
                            index = ifIndex;
                            result = 0;
                            break;
                        }
                        p = Marshal.ReadIntPtr(p, 8);
                    }
                }
                else result = st;
            }
            finally { Marshal.FreeHGlobal(buf); }
            if (result != 0)
            {
                try
                {
                    foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                    {
                        if (string.Equals(ni.Name, alias, StringComparison.OrdinalIgnoreCase))
                        {
                            IPv4InterfaceProperties v4 = ni.GetIPProperties().GetIPv4Properties();
                            if (v4 != null) { index = (uint)v4.Index; result = 0; }
                            break;
                        }
                    }
                }
                catch { }
            }
            return result;
        }
    }

    // -------------------------------------------------------------------- misc
    static class Log
    {
        static readonly object sync = new object();
        public static string Path;
        public static void Write(string message)
        {
            if (Path == null) return;
            lock (sync)
            {
                try
                {
                    FileInfo fi = new FileInfo(Path);
                    if (fi.Exists && fi.Length > 65536) fi.Delete();
                    File.AppendAllText(Path, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + message + Environment.NewLine);
                }
                catch { }
            }
        }
    }

    // Older versions shipped preset service packs (YouTube, Instagram, Facebook, WhatsApp).
    // Presets are gone; this table exists only to migrate an old settings file to plain sites.
    static class LegacyPacks
    {
        public static readonly string[] Names = { "YouTube", "Instagram", "Facebook", "WhatsApp" };

        // Each service also needed its hidden side-domains (video servers, image CDNs, ...).
        public static string[] Domains(string pack)
        {
            switch (pack)
            {
                case "YouTube": return new string[] { "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com", "jnn-pa.googleapis.com", "youtubeembedded-pa.googleapis.com", "yt3.googleusercontent.com" };
                case "Instagram": return new string[] { "instagram.com", "cdninstagram.com", "instagr.am" };
                case "Facebook": return new string[] { "facebook.com", "fb.com", "fb.me", "fbcdn.net", "fbsbx.com", "facebook.net" };
                case "WhatsApp": return new string[] { "whatsapp.com", "whatsapp.net", "wa.me", "whatsapp.biz" };
            }
            return new string[0];
        }
    }

    sealed class Settings
    {
        public bool Enabled = true;
        public List<string> Sites = new List<string>();
        public string WifiAlias = "WiFi";
        public string Dir;
        public bool FirstRun;
        public EventWaitHandle ShowEvent;
        string FilePath { get { return System.IO.Path.Combine(Dir, "settings.txt"); } }

        // Accepts "https://www.example.com/x?y" as well as "example.com".
        public static string NormalizeSite(string s)
        {
            s = (s ?? "").Trim().ToLowerInvariant();
            int p = s.IndexOf("://");
            if (p >= 0) s = s.Substring(p + 3);
            p = s.IndexOfAny(new char[] { '/', '?', '#', ':', ' ' });
            if (p >= 0) s = s.Substring(0, p);
            s = s.Trim('.', ' ');
            if (s.StartsWith("www.")) s = s.Substring(4);
            if (s.Length > 0 && s.IndexOf('.') < 0) s += ".com";
            return s;
        }

        public void Load()
        {
            FirstRun = !System.IO.File.Exists(FilePath);
            string legacyPacks = null;
            try
            {
                if (FirstRun) return;
                foreach (string raw in System.IO.File.ReadAllLines(FilePath))
                {
                    int eq = raw.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = raw.Substring(0, eq).Trim(), val = raw.Substring(eq + 1).Trim();
                    if (key == "enabled") Enabled = val == "1";
                    else if (key == "sites") { Sites = SplitList(val); }
                    else if (key == "packs") { legacyPacks = val; }
                    else if (key == "wifi") { if (val.Length > 0) WifiAlias = val; }
                }
            }
            catch (Exception ex) { Log.Write("settings load: " + ex.Message); }
            if (legacyPacks != null)
            {
                // Preset packs were removed in newer versions; keep the same domains as plain sites.
                foreach (string p in SplitList(legacyPacks))
                    foreach (string d in LegacyPacks.Domains(p))
                        if (!Sites.Contains(d)) Sites.Add(d);
                Log.Write("migrated legacy packs to sites: " + legacyPacks);
            }
        }

        public void Save()
        {
            try
            {
                System.IO.Directory.CreateDirectory(Dir);
                StringBuilder sb = new StringBuilder();
                sb.Append("enabled=").Append(Enabled ? "1" : "0").AppendLine();
                sb.Append("sites=").AppendLine(JoinList(Sites));
                sb.Append("wifi=").AppendLine(WifiAlias);
                System.IO.File.WriteAllText(FilePath, sb.ToString());
            }
            catch (Exception ex) { Log.Write("settings save: " + ex.Message); }
        }

        static List<string> SplitList(string v)
        {
            List<string> l = new List<string>();
            foreach (string s in v.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries)) { string t = s.Trim(); if (t.Length > 0) l.Add(t); }
            return l;
        }
        static string JoinList(List<string> l) { return string.Join(";", l.ToArray()); }
    }

    sealed class Snapshot
    {
        public bool Enabled, WifiPreferred;
        public string Status = "", LastLookup = "", LastError = "", WifiAlias = "";
        public int RouteCount;
        public List<string[]> Routes = new List<string[]>();
        public List<string[]> Recent = new List<string[]>();
    }

    // ------------------------------------------------------------------ engine
    sealed class Engine : IDisposable
    {
        const int TickMs = 700;                       // how often we look at the DNS cache
        const uint TagMetric = 7;                     // marks routes that belong to us
        const int ResolveEverySec = 45;               // refresh a name's addresses at most this often
        const int RecentMax = 150;
        static readonly TimeSpan KeepAfterUnseen = TimeSpan.FromMinutes(10);
        static readonly TimeSpan RememberFor = TimeSpan.FromDays(7);
        static readonly TimeSpan RememberSaveEvery = TimeSpan.FromSeconds(15);
        static readonly TimeSpan RecentKeep = TimeSpan.FromMinutes(45);
        static readonly TimeSpan MetricCheckEvery = TimeSpan.FromSeconds(5);

        sealed class NameInfo { public DateTime LastSeen, LastResolved; public IPAddress[] Addrs = new IPAddress[0]; public bool Queued; }
        sealed class RouteInfo { public Native.MibIpForwardRow2 Row; public string Name; public bool BlockedV6; }
        sealed class RecentInfo { public DateTime LastSeen; public int Hits; }

        public readonly bool DryRun;
        public volatile bool UiVisible;               // the window is open: keep the "recently visited" list fresh
        readonly Settings settings;
        readonly object sync = new object();
        readonly Dictionary<string, NameInfo> names = new Dictionary<string, NameInfo>(StringComparer.Ordinal);
        readonly Dictionary<string, RouteInfo> routes = new Dictionary<string, RouteInfo>(StringComparer.Ordinal);
        readonly Dictionary<string, string> desired = new Dictionary<string, string>(StringComparer.Ordinal);
        readonly Dictionary<string, RecentInfo> recent = new Dictionary<string, RecentInfo>(StringComparer.Ordinal);
        readonly List<string> cachedNames = new List<string>();
        readonly List<string> removeList = new List<string>();
        readonly List<string> pruneList = new List<string>();
        readonly List<KeyValuePair<string, RecentInfo>> recentPrune = new List<KeyValuePair<string, RecentInfo>>();
        readonly List<uint> otherDefault4 = new List<uint>(), otherDefault6 = new List<uint>();
        readonly Queue<string> resolveQueue = new Queue<string>();
        readonly ManualResetEvent loopWake = new ManualResetEvent(false);
        readonly ManualResetEvent resolverWake = new ManualResetEvent(false);
        readonly ManualResetEvent quit = new ManualResetEvent(false);
        readonly WaitHandle[] loopWakeOn;
        readonly Thread loopThread, resolverThread;
        volatile bool stopping;

        string[] suffixes = new string[0];
        bool enabled, wifiUp, ethernetMissing, wifiPreferred;
        uint wifiIndex;
        IPAddress gw4, gw6;
        string lastError = "", autoAlias = "";
        DateTime lastLookupSeen = DateTime.MinValue, lastRememberSave = DateTime.MinValue, lastAutoDetect = DateTime.MinValue, lastMetricCheck = DateTime.MinValue;
        bool rememberDirty;

        public Engine(Settings settings, bool dryRun)
        {
            this.settings = settings;
            DryRun = dryRun;
            enabled = settings.Enabled;
            loopWakeOn = new WaitHandle[] { quit, loopWake };
            RebuildSuffixes();
            LoadRemembered();
            if (!DryRun) CleanupStaleRoutes();
            loopThread = new Thread(Loop); loopThread.IsBackground = true; loopThread.Priority = ThreadPriority.Lowest; loopThread.Name = "WiFiSplit loop";
            resolverThread = new Thread(ResolverLoop); resolverThread.IsBackground = true; resolverThread.Priority = ThreadPriority.Lowest; resolverThread.Name = "WiFiSplit resolver";
            loopThread.Start(); resolverThread.Start();
        }

        public void Dispose()
        {
            stopping = true;
            loopWake.Set(); resolverWake.Set(); quit.Set();
            try { loopThread.Join(2500); resolverThread.Join(2500); } catch { }
            lock (sync)
            {
                ClearRoutesLocked();
                SaveRemembered(true);
            }
        }

        public void SetEnabled(bool on)
        {
            lock (sync)
            {
                enabled = on;
                lastError = "";
                if (!on) ClearRoutesLocked();
                else foreach (NameInfo ni in names.Values) ni.LastResolved = DateTime.MinValue;
            }
            settings.Enabled = on; settings.Save();
            Log.Write(on ? "turned ON" : "turned OFF");
            loopWake.Set(); resolverWake.Set();
        }

        public void SetSites(List<string> sites)
        {
            lock (sync)
            {
                settings.Sites = new List<string>(sites);
                RebuildSuffixes();
                pruneList.Clear();
                foreach (string n in names.Keys) if (!Matches(n)) pruneList.Add(n);
                for (int i = 0; i < pruneList.Count; i++) names.Remove(pruneList[i]);
            }
            settings.Save();
            loopWake.Set();
        }

        public void SetWifiAlias(string alias) { lock (sync) { settings.WifiAlias = alias ?? ""; } settings.Save(); loopWake.Set(); }

        public bool IsEnabled { get { lock (sync) return enabled; } }
        public int RouteCount { get { lock (sync) return routes.Count; } }
        public bool WifiPreferred { get { lock (sync) return wifiPreferred && enabled && wifiUp; } }

        // The WiFi adapter to use: the one chosen in settings, or the first wireless adapter found.
        public string CurrentAlias
        {
            get
            {
                lock (sync)
                {
                    if (settings.WifiAlias.Length > 0) return settings.WifiAlias;
                    if (autoAlias.Length == 0 || DateTime.Now - lastAutoDetect > TimeSpan.FromSeconds(10))
                    {
                        lastAutoDetect = DateTime.Now;
                        autoAlias = Native.DetectWifiAlias() ?? "";
                    }
                    return autoAlias;
                }
            }
        }

        public Snapshot GetSnapshot()
        {
            Snapshot s = new Snapshot();
            lock (sync)
            {
                s.Enabled = enabled;
                s.WifiAlias = CurrentAlias;
                s.LastError = lastError;
                s.RouteCount = routes.Count;
                s.WifiPreferred = wifiPreferred && enabled && wifiUp;
                s.LastLookup = lastLookupSeen == DateTime.MinValue ? "none yet" : lastLookupSeen.ToString("HH:mm:ss");
                foreach (KeyValuePair<string, RouteInfo> kv in routes)
                {
                    RouteInfo r = kv.Value;
                    s.Routes.Add(new string[] { r.Name, kv.Key, r.BlockedV6 ? "IPv6 blocked (WiFi has no IPv6, so IPv4 is used)" : "via WiFi" });
                }
                s.Routes.Sort(delegate(string[] a, string[] b) { return string.CompareOrdinal(a[0], b[0]); });
                foreach (KeyValuePair<string, RecentInfo> kv in recent) s.Recent.Add(new string[] { kv.Key, kv.Value.LastSeen.ToString("HH:mm"), kv.Value.Hits.ToString() });
                s.Recent.Sort(delegate(string[] a, string[] b) { return string.CompareOrdinal(b[1], a[1]); });

                if (!enabled) s.Status = "OFF - everything uses the other connection.";
                else if (wifiIndex == 0) s.Status = s.WifiAlias.Length == 0 ? "No WiFi adapter found yet. Connect to WiFi, or pick the adapter in Settings." : "Can't find a WiFi adapter named \"" + s.WifiAlias + "\". Pick the right one in Settings.";
                else if (!wifiUp) s.Status = "Waiting for WiFi... \"" + s.WifiAlias + "\" is not connected. Until then everything uses the other connection.";
                else
                {
                    s.Status = "ON - \"" + s.WifiAlias + "\" is connected (gateway " + gw4 + "). " + routes.Count + " address" + (routes.Count == 1 ? "" : "es") + " of your websites go through WiFi.";
                    if (gw6 == null) s.Status += " WiFi has no IPv6, so those sites use IPv4 on WiFi.";
                    if (ethernetMissing) s.Status += " NOTE: no other connection is active, so everything is on WiFi.";
                }
            }
            return s;
        }

        public void RecheckNow() { lock (sync) { lastMetricCheck = DateTime.MinValue; } loopWake.Set(); }

        // ------------------------------------------------------------ internals
        void RebuildSuffixes()
        {
            suffixes = settings.Sites.ToArray();
        }

        bool Matches(string name)
        {
            string[] su = suffixes;
            for (int i = 0; i < su.Length; i++)
                if (name.Length == su[i].Length ? string.Equals(name, su[i], StringComparison.Ordinal) : (name.Length > su[i].Length && name.EndsWith(su[i], StringComparison.Ordinal) && name[name.Length - su[i].Length - 1] == '.')) return true;
            return false;
        }

        // "player CDN . example . co . uk" -> "example.co.uk", "a.b.youtube.com" -> "youtube.com"
        static readonly HashSet<string> SecondLevel = new HashSet<string>(new string[] { "co", "com", "org", "net", "gov", "edu", "ac", "sch", "mil", "or", "ne", "go", "gob", "id" }, StringComparer.Ordinal);

        public static string RegistrableName(string name)
        {
            if (name.Length < 4 || name.IndexOf('.') < 0) return null;
            if (name.EndsWith(".arpa") || name.EndsWith(".local") || name.EndsWith(".localhost") || name.EndsWith(".lan") || name.EndsWith(".home") || name.EndsWith(".internal") || name.EndsWith(".intranet") || name.EndsWith(".corp")) return null;
            bool address = true;
            for (int i = 0; i < name.Length; i++) { char c = name[i]; if (!(char.IsDigit(c) || c == '.')) { address = false; break; } }
            if (address) return null;
            string[] labels = name.Split('.');
            int take = 2;
            string tld = labels[labels.Length - 1];
            if (labels.Length >= 3 && tld.Length == 2 && SecondLevel.Contains(labels[labels.Length - 2])) take = 3;
            return string.Join(".", labels, labels.Length - take, take);
        }

        void Loop()
        {
            while (!stopping)
            {
                try { Tick(); }
                catch (Exception ex) { lastError = "Problem: " + ex.Message; Log.Write("tick error: " + ex.Message); }
                loopWake.Reset();
                if (WaitHandle.WaitAny(loopWakeOn, TickMs) == 0) break;
            }
        }

        void ResolverLoop()
        {
            while (!stopping)
            {
                string name = null;
                lock (sync) { if (resolveQueue.Count > 0) name = resolveQueue.Dequeue(); }
                if (name == null) { resolverWake.Reset(); if (quit.WaitOne(1000)) break; resolverWake.WaitOne(1000); continue; }
                IPAddress[] addrs;
                try { addrs = Native.Resolve(name); }
                catch { addrs = new IPAddress[0]; }
                lock (sync)
                {
                    NameInfo ni;
                    if (names.TryGetValue(name, out ni)) { ni.Addrs = addrs; ni.LastResolved = DateTime.Now; ni.Queued = false; }
                }
            }
        }

        void Tick()
        {
            List<Native.MibIpForwardRow2> table = Native.GetRoutes();
            string alias = CurrentAlias;
            uint idx;
            if (Native.AliasToIndex(alias, out idx) != 0) idx = 0;
            IPAddress g4 = null, g6 = null;
            otherDefault4.Clear(); otherDefault6.Clear();
            for (int i = 0; i < table.Count; i++)
            {
                Native.MibIpForwardRow2 r = table[i];
                if (r.PrefixLength != 0) continue;
                if (r.Prefix.IsDefaultV4) { if (r.InterfaceIndex == idx) g4 = r.NextHop.ToIP(); else otherDefault4.Add(r.InterfaceIndex); }
                else if (r.Prefix.IsDefaultV6) { if (r.InterfaceIndex == idx) g6 = r.NextHop.ToIP(); else otherDefault6.Add(r.InterfaceIndex); }
            }

            // A route alone is not proof of life: Windows can leave a stale default route on a
            // disconnected adapter, so also require the adapter to report OperStatus "up".
            List<Native.AdapterInfo> adapters = Native.GetAdapters();
            bool operUp = true;   // if the adapter list fails, keep the old behaviour
            if (adapters != null)
                foreach (Native.AdapterInfo a in adapters)
                    if (a.Index == idx) { operUp = a.OperStatus == 1; break; }

            lock (sync)
            {
                ethernetMissing = otherDefault4.Count == 0;
                bool up = idx != 0 && g4 != null && operUp;
                bool gatewayChanged = up && wifiUp && !SameAddress(g4, gw4);
                wifiIndex = idx;
                if (up != wifiUp || gatewayChanged)
                {
                    Log.Write(up ? "WiFi up, gateway " + g4 + (g6 != null ? ", IPv6 gateway " + g6 : ", no IPv6") : "WiFi down");
                    wifiUp = up; gw4 = g4; gw6 = g6;
                    ClearRoutesLocked();
                    foreach (NameInfo ni in names.Values) ni.LastResolved = DateTime.MinValue;
                    EnqueueStaleLocked(DateTime.Now, true);
                }
                bool routeWork = enabled && wifiUp;
                if (!routeWork && !UiVisible) return;

                DateTime now = DateTime.Now;
                Native.GetCachedNames(cachedNames);
                for (int i = 0; i < cachedNames.Count; i++)
                {
                    string n = cachedNames[i];
                    if (routeWork && Matches(n))
                    {
                        NameInfo ni;
                        if (!names.TryGetValue(n, out ni)) { ni = new NameInfo(); names[n] = ni; rememberDirty = true; }
                        ni.LastSeen = now;
                        lastLookupSeen = now;
                    }
                    string domain = RegistrableName(n);
                    if (domain != null)
                    {
                        RecentInfo ri;
                        if (!recent.TryGetValue(domain, out ri)) { ri = new RecentInfo(); recent[domain] = ri; }
                        ri.LastSeen = now; ri.Hits++;
                    }
                }
                if (routeWork)
                {
                    EnqueueStaleLocked(now, false);
                    SyncRoutesLocked(now);
                    PruneLocked(now);
                    if (rememberDirty && now - lastRememberSave > RememberSaveEvery) { SaveRemembered(false); lastRememberSave = now; }
                }
                if (recent.Count > 0) PruneRecentLocked(now);
                if (now - lastMetricCheck > MetricCheckEvery) { lastMetricCheck = now; wifiPreferred = wifiUp && CheckWifiPreferred(adapters, g6 != null); }
            }
        }

        // True when Windows would send general traffic through WiFi rather than the other connection.
        bool CheckWifiPreferred(List<Native.AdapterInfo> adapters, bool wifiHasV6)
        {
            if (adapters == null) return false;
            int wifiMetric4 = -1, wifiMetric6 = -1, other4 = int.MaxValue, other6 = int.MaxValue;
            foreach (Native.AdapterInfo a in adapters)
            {
                if (a.Index == wifiIndex) { wifiMetric4 = a.Metric4; wifiMetric6 = a.Metric6; }
                else
                {
                    if (otherDefault4.Contains(a.Index) && a.Metric4 < other4) other4 = a.Metric4;
                    if (otherDefault6.Contains(a.Index) && a.Metric6 < other6) other6 = a.Metric6;
                }
            }
            if (wifiMetric4 < 0) return false;
            bool preferred4 = otherDefault4.Count > 0 && other4 != int.MaxValue && wifiMetric4 <= other4;
            bool preferred6 = wifiHasV6 && otherDefault6.Count > 0 && other6 != int.MaxValue && wifiMetric6 <= other6;
            return preferred4 || preferred6;
        }

        static bool SameAddress(IPAddress a, IPAddress b)
        {
            if (a == null || b == null) return false;
            byte[] x = a.GetAddressBytes(), y = b.GetAddressBytes();
            if (x.Length != y.Length) return false;
            for (int i = 0; i < x.Length; i++) if (x[i] != y[i]) return false;
            return true;
        }

        void EnqueueStaleLocked(DateTime now, bool afterChange)
        {
            int limit = afterChange ? 40 : 12;
            foreach (KeyValuePair<string, NameInfo> kv in names)
            {
                NameInfo ni = kv.Value;
                if (ni.Queued || ni.LastResolved.AddSeconds(ResolveEverySec) > now) continue;
                if (now - ni.LastSeen > RememberFor) continue;
                ni.Queued = true;
                resolveQueue.Enqueue(kv.Key);
                if (--limit <= 0) break;
            }
            if (resolveQueue.Count > 0) resolverWake.Set();
        }

        void SyncRoutesLocked(DateTime now)
        {
            DateTime keepBefore = now - KeepAfterUnseen;
            desired.Clear();
            foreach (KeyValuePair<string, NameInfo> kv in names)
            {
                if (kv.Value.LastSeen < keepBefore || kv.Value.Addrs.Length == 0) continue;
                IPAddress[] a = kv.Value.Addrs;
                for (int i = 0; i < a.Length; i++) desired[a[i].ToString()] = kv.Key;
            }

            removeList.Clear();
            foreach (KeyValuePair<string, RouteInfo> kv in routes) if (!desired.ContainsKey(kv.Key)) removeList.Add(kv.Key);
            for (int i = 0; i < removeList.Count; i++) RemoveRouteLocked(removeList[i]);

            foreach (KeyValuePair<string, string> kv in desired)
            {
                if (routes.ContainsKey(kv.Key)) continue;
                IPAddress a;
                try { a = IPAddress.Parse(kv.Key); } catch { continue; }
                AddRouteLocked(a, kv.Value);
            }
        }

        void AddRouteLocked(IPAddress a, string name)
        {
            RouteInfo ri = new RouteInfo();
            ri.Name = name;
            bool v4 = a.AddressFamily == AddressFamily.InterNetwork;
            if (v4) { ri.Row.InterfaceIndex = wifiIndex; ri.Row.NextHop = Native.SockAddrInet.FromIP(gw4, 0); }
            else if (gw6 != null) { ri.Row.InterfaceIndex = wifiIndex; ri.Row.NextHop = Native.SockAddrInet.FromIP(gw6, wifiIndex); }
            else
            {
                // WiFi has no IPv6: send IPv6 attempts for this address to a dead end so
                // programs fall back to IPv4, which then goes through WiFi.
                ri.BlockedV6 = true;
                ri.Row.InterfaceIndex = 1;
            }
            ri.Row.Prefix = Native.SockAddrInet.FromIP(a, 0);
            ri.Row.PrefixLength = (byte)(v4 ? 32 : 128);
            ri.Row.ValidLifetime = 0xFFFFFFFF;
            ri.Row.PreferredLifetime = 0xFFFFFFFF;
            ri.Row.Metric = TagMetric;
            ri.Row.Protocol = 3;
            uint st = DryRun ? 0 : Native.AddRoute(ref ri.Row);
            if (st == 0 || st == 5010 || st == 80)
            {
                routes[a.ToString()] = ri;
                if (DryRun) Log.Write("[dry-run] route " + a + " (" + name + ")" + (ri.BlockedV6 ? " - IPv6 blocked" : " via WiFi"));
            }
            else
            {
                lastError = "Could not route " + a + ": " + Native.Message(st);
                Log.Write(lastError);
            }
        }

        void RemoveRouteLocked(string key)
        {
            RouteInfo ri = routes[key];
            routes.Remove(key);
            if (DryRun) { Log.Write("[dry-run] remove route " + key); return; }
            uint st = Native.DeleteRoute(ref ri.Row);
            if (st != 0 && st != 1168 && st != 2) { lastError = "Could not remove route " + key + ": " + Native.Message(st); Log.Write(lastError); }
        }

        void ClearRoutesLocked()
        {
            removeList.Clear();
            foreach (KeyValuePair<string, RouteInfo> kv in routes) removeList.Add(kv.Key);
            for (int i = 0; i < removeList.Count; i++) RemoveRouteLocked(removeList[i]);
        }

        // Remove routes left behind by an earlier run that was not switched off cleanly.
        void CleanupStaleRoutes()
        {
            try
            {
                List<Native.MibIpForwardRow2> table = Native.GetRoutes();
                uint idx; Native.AliasToIndex(CurrentAlias, out idx);
                foreach (Native.MibIpForwardRow2 r in table)
                {
                    bool host = r.PrefixLength == 32 || r.PrefixLength == 128;
                    if (!host || r.Metric != TagMetric || (r.InterfaceIndex != idx && r.InterfaceIndex != 1)) continue;
                    Native.MibIpForwardRow2 copy = r;
                    uint st = Native.DeleteRoute(ref copy);
                    Log.Write("cleaned leftover route " + r.Prefix.ToIP() + " (" + st + ")");
                }
            }
            catch (Exception ex) { Log.Write("cleanup: " + ex.Message); }
        }

        void PruneRecentLocked(DateTime now)
        {
            recentPrune.Clear();
            foreach (KeyValuePair<string, RecentInfo> kv in recent) if (now - kv.Value.LastSeen > RecentKeep) recentPrune.Add(kv);
            for (int i = 0; i < recentPrune.Count; i++) recent.Remove(recentPrune[i].Key);
            if (recent.Count > RecentMax)
            {
                recentPrune.Clear();
                foreach (KeyValuePair<string, RecentInfo> kv in recent) recentPrune.Add(kv);
                recentPrune.Sort(delegate(KeyValuePair<string, RecentInfo> a, KeyValuePair<string, RecentInfo> b) { return a.Value.LastSeen.CompareTo(b.Value.LastSeen); });
                for (int i = 0; i < recent.Count - RecentMax; i++) recent.Remove(recentPrune[i].Key);
            }
        }

        // Names we saw recently, so switching ON again (or rebooting) is instant.
        string RememberPath { get { return System.IO.Path.Combine(settings.Dir, "remember.txt"); } }

        void LoadRemembered()
        {
            try
            {
                if (!System.IO.File.Exists(RememberPath)) return;
                DateTime now = DateTime.Now;
                lock (sync)
                {
                    foreach (string line in System.IO.File.ReadAllLines(RememberPath))
                    {
                        int bar = line.LastIndexOf('|');
                        if (bar <= 0) continue;
                        DateTime seen;
                        if (!DateTime.TryParse(line.Substring(bar + 1), null, System.Globalization.DateTimeStyles.RoundtripKind, out seen)) continue;
                        if (now - seen > RememberFor) continue;
                        NameInfo ni = new NameInfo(); ni.LastSeen = seen;
                        names[line.Substring(0, bar)] = ni;
                    }
                }
            }
            catch (Exception ex) { Log.Write("remembered load: " + ex.Message); }
        }

        void SaveRemembered(bool force)
        {
            if (!rememberDirty && !force) return;
            try
            {
                DateTime now = DateTime.Now;
                List<KeyValuePair<string, DateTime>> keep = new List<KeyValuePair<string, DateTime>>();
                foreach (KeyValuePair<string, NameInfo> kv in names) if (now - kv.Value.LastSeen <= RememberFor) keep.Add(new KeyValuePair<string, DateTime>(kv.Key, kv.Value.LastSeen));
                keep.Sort(delegate(KeyValuePair<string, DateTime> a, KeyValuePair<string, DateTime> b) { return b.Value.CompareTo(a.Value); });
                if (keep.Count > 800) keep.RemoveRange(800, keep.Count - 800);
                StringBuilder sb = new StringBuilder();
                foreach (KeyValuePair<string, DateTime> kv in keep) sb.Append(kv.Key).Append('|').AppendLine(kv.Value.ToString("o"));
                System.IO.Directory.CreateDirectory(settings.Dir);
                System.IO.File.WriteAllText(RememberPath, sb.ToString());
                rememberDirty = false;
                lastRememberSave = now;
            }
            catch (Exception ex) { Log.Write("remembered save: " + ex.Message); }
        }

        void PruneLocked(DateTime now)
        {
            pruneList.Clear();
            foreach (KeyValuePair<string, NameInfo> kv in names) if (now - kv.Value.LastSeen > RememberFor) pruneList.Add(kv.Key);
            for (int i = 0; i < pruneList.Count; i++) names.Remove(pruneList[i]);
        }
    }

#if !CONSOLE
    // -------------------------------------------------------------------- icons
    static class Icons
    {
        static Icon on, off;
        public static Icon On { get { if (on == null) on = Build(true); return on; } }
        public static Icon Off { get { if (off == null) off = Build(false); return off; } }

        static Icon Build(bool isOn)
        {
            int[] sizes = new int[] { 16, 20, 24, 32, 40, 48 };
            List<byte[]> pngs = new List<byte[]>();
            foreach (int s in sizes)
            {
                using (Bitmap b = Draw(isOn, s))
                using (MemoryStream ms = new MemoryStream()) { b.Save(ms, System.Drawing.Imaging.ImageFormat.Png); pngs.Add(ms.ToArray()); }
            }
            MemoryStream raw = new MemoryStream();
            using (BinaryWriter w = new BinaryWriter(raw))
            {
                w.Write((ushort)0); w.Write((ushort)1); w.Write((ushort)sizes.Length);
                int offset = 6 + 16 * sizes.Length;
                for (int i = 0; i < sizes.Length; i++)
                {
                    w.Write((byte)sizes[i]); w.Write((byte)sizes[i]); w.Write((byte)0); w.Write((byte)0);
                    w.Write((ushort)1); w.Write((ushort)32); w.Write(pngs[i].Length); w.Write(offset);
                    offset += pngs[i].Length;
                }
                foreach (byte[] p in pngs) w.Write(p);
                raw.Position = 0;
                try { return new Icon(raw); }
                catch { using (Bitmap fb = Draw(isOn, 24)) return Icon.FromHandle(fb.GetHicon()); }
            }
        }

        // A Wi-Fi symbol: a dot with three arcs above it.
        static Bitmap Draw(bool isOn, int size)
        {
            Bitmap bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                Color c = isOn ? Color.FromArgb(0x1B, 0x9E, 0x4B) : Color.FromArgb(0xA0, 0xA0, 0xA0);
                float cx = size / 2f, cy = size * 0.76f, dot = size * 0.17f;
                using (SolidBrush br = new SolidBrush(c)) g.FillEllipse(br, cx - dot / 2, cy - dot / 2, dot, dot);
                float penWidth = Math.Max(1.6f, size * 0.115f);
                using (Pen pen = new Pen(c, penWidth))
                {
                    pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                    for (int i = 1; i <= 3; i++)
                    {
                        float r = size * (0.13f + 0.135f * i);
                        g.DrawArc(pen, new RectangleF(cx - r, cy - r, 2 * r, 2 * r), 225f, 90f);
                    }
                }
                if (!isOn)
                {
                    using (Pen pen = new Pen(Color.FromArgb(0xD9, 0x3A, 0x3A), Math.Max(1.6f, size * 0.1f)))
                    {
                        pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round;
                        g.DrawLine(pen, size * 0.14f, size * 0.86f, size * 0.86f, size * 0.14f);
                    }
                }
            }
            return bmp;
        }
    }

    // ------------------------------------------------------- start with Windows
    static class Startup
    {
        public const string TaskName = "WiFiSplit";

        // 1 = enabled, 0 = disabled, -1 = not installed
        public static int State()
        {
            string o = RunPowershell("(Get-ScheduledTask -TaskName WiFiSplit -ErrorAction SilentlyContinue).State", 20000);
            if (o == null) return -1;
            o = o.Trim();
            if (o.Length == 0) return -1;
            return o.IndexOf("Disabled", StringComparison.OrdinalIgnoreCase) >= 0 ? 0 : 1;
        }

        public static bool Set(bool on)
        {
            bool ok;
            if (on)
            {
                // Registered for whoever is signed in on screen, so it starts in their tray at every logon.
                string script =
                    "$u = (Get-CimInstance Win32_ComputerSystem).UserName; " +
                    "if (-not $u) { $u = [Security.Principal.WindowsIdentity]::GetCurrent().Name }; " +
                    "$a = New-ScheduledTaskAction -Execute '" + Application.ExecutablePath.Replace("'", "''") + "'; " +
                    "$t = New-ScheduledTaskTrigger -AtLogOn -User $u; " +
                    "$p = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest; " +
                    "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero); " +
                    "Register-ScheduledTask -TaskName WiFiSplit -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null";
                ok = RunPowershell("-EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(script)), 45000) != null;
            }
            else ok = RunPowershell("schtasks.exe /Change /TN WiFiSplit /DISABLE", 20000) != null;
            Log.Write("start with Windows -> " + on + " (" + ok + ")");
            return ok;
        }

        static string RunPowershell(string arguments, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive " + arguments);
                psi.UseShellExecute = false; psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    string error = p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return null; }
                    if (p.ExitCode != 0) { Log.Write("helper failed (" + p.ExitCode + "): " + error.Trim()); return null; }
                    return output;
                }
            }
            catch (Exception ex) { Log.Write("helper error: " + ex.Message); return null; }
        }
    }

    // Changes which connection Windows prefers, using only built-in Windows tools.
    static class NetFix
    {
        public static bool MakeOtherConnectionPreferred(string wifiAlias)
        {
            string name = wifiAlias.Replace("\"", "");
            bool v4 = Run("netsh.exe", "interface ipv4 set interface name=\"" + name + "\" metric=100");
            bool v6 = Run("netsh.exe", "interface ipv6 set interface name=\"" + name + "\" metric=100");
            Log.Write("make other connection preferred: IPv4 " + v4 + ", IPv6 " + v6);
            return v4 && v6;
        }

        public static bool Run(string file, string arguments)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(file, arguments);
                psi.UseShellExecute = false; psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd(), error = p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(20000)) { try { p.Kill(); } catch { } return false; }
                    if (p.ExitCode != 0) Log.Write(file + " failed (" + p.ExitCode + "): " + (output + " " + error).Trim());
                    return p.ExitCode == 0;
                }
            }
            catch (Exception ex) { Log.Write(file + " error: " + ex.Message); return false; }
        }
    }

    // ------------------------------------------------------------------ window
    sealed class MainForm : Form
    {
        readonly TrayApp app;
        public readonly Button BtnToggle = new Button();
        public readonly Label LblStatus = new Label();
        public readonly TabControl Tabs = new TabControl();
        public readonly TabPage TabSites = new TabPage("Websites");
        public readonly TabPage TabRecent = new TabPage("Recently visited");
        public readonly TabPage TabSettings = new TabPage("Settings");
        public readonly TextBox TxtSite = new TextBox();
        public readonly ListBox LstSites = new ListBox();
        public readonly ListView LvRoutes = new ListView();
        public readonly ListView LvRecent = new ListView();
        public readonly ComboBox CmbAdapter = new ComboBox();
        public readonly CheckBox ChkStartup = new CheckBox();
        public readonly Label LblWarn = new Label();
        public readonly Button BtnFix = new Button();
        bool updating;
        string lastSites, lastRoutes, lastRecent, lastWarn;

        public MainForm(TrayApp app)
        {
            this.app = app;
            Text = "WiFi Split";
            ClientSize = new Size(480, 552);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.White;

            BtnToggle.SetBounds(12, 12, 456, 46);
            BtnToggle.FlatStyle = FlatStyle.Flat;
            BtnToggle.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
            BtnToggle.FlatAppearance.BorderSize = 0;
            BtnToggle.Click += delegate { app.Toggle(); RefreshView(true); };
            Controls.Add(BtnToggle);

            LblStatus.SetBounds(14, 64, 456, 64);
            LblStatus.ForeColor = Color.FromArgb(0x33, 0x33, 0x33);
            Controls.Add(LblStatus);

            Tabs.SetBounds(12, 132, 456, 408);
            Tabs.Controls.Add(TabSites);
            Tabs.Controls.Add(TabRecent);
            Tabs.Controls.Add(TabSettings);
            Controls.Add(Tabs);

            // --- websites
            TabSites.Controls.Add(Hint("Type website names, one or several at a time, for example:   tiktok.com reddit\n(sub-domains are included automatically - you never deal with addresses).", 8, 6, 420, 32));
            TxtSite.SetBounds(8, 40, 318, 25);
            TabSites.Controls.Add(TxtSite);
            Button add = new Button(); add.Text = "Add"; add.SetBounds(332, 38, 108, 27); add.Click += delegate { AddSites(TxtSite.Text); };
            TabSites.Controls.Add(add);
            LstSites.SetBounds(8, 70, 318, 150);
            LstSites.SelectionMode = SelectionMode.MultiExtended;
            LstSites.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Delete) { RemoveSelected(); e.SuppressKeyPress = true; } };
            TabSites.Controls.Add(LstSites);
            Button remove = new Button(); remove.Text = "Remove selected"; remove.SetBounds(332, 68, 108, 27); remove.Click += delegate { RemoveSelected(); };
            TabSites.Controls.Add(remove);
            TabSites.Controls.Add(Hint("Only these websites use WiFi. Everything else uses your other connection.", 332, 104, 108, 116));
            GroupBox routes = Group(TabSites, "Going through WiFi right now", 8, 226, 428, 136);
            LvRoutes.SetBounds(10, 22, 408, 108);
            ListViewSetup(LvRoutes, "Website", 236, "Address", 170);
            routes.Controls.Add(LvRoutes);
            AcceptButton = add;
            TxtSite.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Enter) { AddSites(TxtSite.Text); e.SuppressKeyPress = true; } };

            // --- recently visited
            TabRecent.Controls.Add(Hint("Websites this PC has looked up recently. If a site loads its pictures, video or login from other domains, add those too.", 8, 6, 420, 32));
            LvRecent.SetBounds(8, 40, 428, 292);
            ListViewSetup(LvRecent, "Website", 256, "Last lookup", 96);
            LvRecent.Columns.Add("Lookups", 70);
            LvRecent.ItemActivate += delegate { AddRecent(); };
            TabRecent.Controls.Add(LvRecent);
            Button addRecent = new Button(); addRecent.Text = "Add selected to my websites"; addRecent.SetBounds(8, 336, 428, 27); addRecent.Click += delegate { AddRecent(); };
            TabRecent.Controls.Add(addRecent);

            // --- settings
            GroupBox adapter = Group(TabSettings, "WiFi adapter (only your websites use it)", 8, 6, 428, 62);
            CmbAdapter.SetBounds(10, 26, 408, 24);
            CmbAdapter.DropDownStyle = ComboBoxStyle.DropDownList;
            CmbAdapter.DropDown += delegate { FillAdapters(); };
            CmbAdapter.SelectedIndexChanged += delegate { if (!updating && CmbAdapter.SelectedItem != null) app.SetWifiAlias((string)CmbAdapter.SelectedItem); };
            adapter.Controls.Add(CmbAdapter);
            ChkStartup.SetBounds(12, 78, 420, 24);
            ChkStartup.Text = "Start with Windows (silent, returns to the last ON/OFF state)";
            ChkStartup.CheckedChanged += delegate { if (!updating && ChkStartup.Focused) app.SetStartup(ChkStartup.Checked); };
            TabSettings.Controls.Add(ChkStartup);
            LblWarn.SetBounds(12, 108, 420, 44);
            LblWarn.ForeColor = Color.FromArgb(0xB0, 0x30, 0x30);
            LblWarn.Text = "Windows currently prefers WiFi over your other connection, so other traffic may use WiFi as well.";
            TabSettings.Controls.Add(LblWarn);
            BtnFix.SetBounds(12, 154, 420, 28);
            BtnFix.Text = "Fix: make the other connection preferred";
            BtnFix.Click += delegate { app.FixMetric(); };
            TabSettings.Controls.Add(BtnFix);
            TabSettings.Controls.Add(Hint("WiFiSplit " + TrayApp.Version + " - free and open source (MIT licence).\n" +
                "It only changes Windows' routing table. Nothing is installed besides this program, and it never sends anything anywhere.\n\n" +
                "Left-click the tray icon to switch on or off. Closing this window keeps WiFiSplit running in the tray; use the tray menu to exit.",
                12, 194, 420, 160));
        }

        static Label Hint(string text, int x, int y, int width, int height)
        {
            Label l = new Label();
            l.Text = text;
            l.SetBounds(x, y, width, height);
            l.ForeColor = Color.FromArgb(0x66, 0x66, 0x66);
            return l;
        }

        static GroupBox Group(Control parent, string text, int x, int y, int width, int height)
        {
            GroupBox g = new GroupBox();
            g.Text = text;
            g.SetBounds(x, y, width, height);
            parent.Controls.Add(g);
            return g;
        }

        static void ListViewSetup(ListView lv, string c1, int w1, string c2, int w2)
        {
            lv.View = View.Details;
            lv.FullRowSelect = true;
            lv.Columns.Add(c1, w1);
            lv.Columns.Add(c2, w2);
        }

        void AddSites(string text)
        {
            List<string> sites = new List<string>(app.Settings.Sites);
            int added = 0;
            foreach (string part in text.Split(new char[] { ' ', ',', ';', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string site = Settings.NormalizeSite(part);
                if (site.Length == 0 || site.IndexOf('.') < 0) continue;
                if (!sites.Contains(site)) { sites.Add(site); added++; }
            }
            if (added == 0)
            {
                MessageBox.Show(this, "Type a website name, for example  tiktok.com  (or just  tiktok).", "WiFi Split", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            app.SetSites(sites);
            TxtSite.Clear();
            RefreshView(true);
        }

        void RemoveSelected()
        {
            if (LstSites.SelectedItems.Count == 0) return;
            List<string> sites = new List<string>(app.Settings.Sites);
            foreach (string item in LstSites.SelectedItems) sites.Remove(item);
            app.SetSites(sites);
            RefreshView(true);
        }

        void AddRecent()
        {
            if (LvRecent.SelectedItems.Count == 0) return;
            List<string> sites = new List<string>(app.Settings.Sites);
            foreach (ListViewItem item in LvRecent.SelectedItems) if (!sites.Contains(item.Text)) sites.Add(item.Text);
            app.SetSites(sites);
            RefreshView(true);
        }

        public void FillAdapters()
        {
            string current = app.Engine.CurrentAlias;
            List<string> items = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (ni.Name.StartsWith("Local Area Connection*")) continue;
                    items.Add(ni.Name);
                }
            }
            catch { }
            if (current.Length > 0 && !items.Contains(current)) items.Insert(0, current);
            updating = true;
            CmbAdapter.BeginUpdate();
            CmbAdapter.Items.Clear();
            foreach (string i in items) CmbAdapter.Items.Add(i);
            CmbAdapter.SelectedItem = current.Length > 0 ? current : null;
            CmbAdapter.EndUpdate();
            updating = false;
        }

        public void RefreshView(bool force)
        {
            Snapshot s = app.Engine.GetSnapshot();
            BtnToggle.Text = s.Enabled ? "WiFi Split is ON   (click to turn OFF)" : "WiFi Split is OFF   (click to turn ON)";
            BtnToggle.BackColor = s.Enabled ? Color.FromArgb(0x1B, 0x9E, 0x4B) : Color.FromArgb(0x9A, 0x9A, 0x9A);
            BtnToggle.ForeColor = Color.White;
            string status = s.Status + "\nLast lookup from your list: " + s.LastLookup + (s.LastError.Length > 0 ? "\n" + s.LastError : "");
            if (force || LblStatus.Text != status) LblStatus.Text = status;
            if (force || CmbAdapter.SelectedItem == null || (string)CmbAdapter.SelectedItem != s.WifiAlias) FillAdapters();

            string sites = string.Join(",", app.Settings.Sites.ToArray());
            if (force || lastSites != sites)
            {
                LstSites.BeginUpdate();
                LstSites.Items.Clear();
                foreach (string x in app.Settings.Sites) LstSites.Items.Add(x);
                LstSites.EndUpdate();
                lastSites = sites;
            }

            StringBuilder sig = new StringBuilder();
            foreach (string[] r in s.Routes) sig.Append(r[0]).Append(r[1]);
            string routesSig = sig.ToString();
            if (force || lastRoutes != routesSig)
            {
                LvRoutes.BeginUpdate();
                LvRoutes.Items.Clear();
                foreach (string[] r in s.Routes)
                {
                    ListViewItem it = new ListViewItem(r[0]);
                    it.SubItems.Add(r[1]);
                    LvRoutes.Items.Add(it);
                }
                LvRoutes.EndUpdate();
                lastRoutes = routesSig;
            }

            sig.Length = 0;
            foreach (string[] r in s.Recent) sig.Append(r[0]).Append(r[1]);
            string recentSig = sig.ToString();
            if (force || lastRecent != recentSig)
            {
                int topIndex = LvRecent.TopItem == null ? 0 : LvRecent.TopItem.Index;
                string selectedTag = LvRecent.SelectedItems.Count > 0 ? LvRecent.SelectedItems[0].Text : null;
                LvRecent.BeginUpdate();
                LvRecent.Items.Clear();
                foreach (string[] r in s.Recent)
                {
                    ListViewItem it = new ListViewItem(r[0]);
                    it.SubItems.Add(r[1]);
                    it.SubItems.Add(r[2]);
                    if (r[0] == selectedTag) it.Selected = true;
                    LvRecent.Items.Add(it);
                }
                LvRecent.EndUpdate();
                if (topIndex > 0 && topIndex < LvRecent.Items.Count) LvRecent.TopItem = LvRecent.Items[topIndex];
                lastRecent = recentSig;
            }

            string warn = s.WifiPreferred ? "1" : "0";
            if (force || lastWarn != warn)
            {
                LblWarn.Visible = s.WifiPreferred;
                BtnFix.Visible = s.WifiPreferred;
                lastWarn = warn;
            }
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (app != null && app.Engine != null) app.Engine.UiVisible = Visible;
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!app.Exiting && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); }
            base.OnFormClosing(e);
        }
    }

    // -------------------------------------------------------------------- tray
    sealed class TrayApp : ApplicationContext
    {
        public const string Version = "1.0.1";
        public readonly Settings Settings;
        public readonly Engine Engine;
        public bool Exiting;
        NotifyIcon tray;
        ContextMenuStrip menu;
        ToolStripMenuItem miToggle, miAdd, miRemove, miRecent, miWindow, miStartup, miExit;
        MainForm form;
        System.Windows.Forms.Timer uiTimer, clickTimer;
        RegisteredWaitHandle showHandle;
        string lastTip = "";
        int startupState = -2;

        public TrayApp(Settings settings, Engine engine)
        {
            Settings = settings;
            Engine = engine;
            form = new MainForm(this);

            miToggle = Item("WiFi Split", delegate { Toggle(); });
            miAdd = Item("Add a website...", delegate { ShowWindow(form.TxtSite); });
            miRemove = Item("Remove a website...", delegate { ShowWindow(form.LstSites); });
            miRecent = Item("Recently visited websites...", delegate { ShowWindow(form.LvRecent); });
            miWindow = Item("Open WiFi Split", delegate { ShowWindow(null); });
            miStartup = new ToolStripMenuItem("Start with Windows");
            miStartup.Click += delegate { SetStartup(miStartup.Checked != true); };
            miExit = Item("Exit", delegate { Exit(); });

            menu = new ContextMenuStrip();
            menu.Items.Add(miToggle);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miAdd);
            menu.Items.Add(miRemove);
            menu.Items.Add(miRecent);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miWindow);
            menu.Items.Add(miStartup);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miExit);
            menu.Opening += delegate { RefreshMenu(); };

            tray = new NotifyIcon();
            tray.Icon = Icons.Off;
            tray.ContextMenuStrip = menu;
            tray.Text = "WiFi Split";
            tray.Visible = true;
            tray.MouseUp += delegate(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) clickTimer.Start(); };
            tray.DoubleClick += delegate { clickTimer.Stop(); ShowWindow(null); };
            tray.BalloonTipClicked += delegate { ShowWindow(null); };

            clickTimer = new System.Windows.Forms.Timer();
            clickTimer.Interval = 220;
            clickTimer.Tick += delegate { clickTimer.Stop(); Toggle(); };

            uiTimer = new System.Windows.Forms.Timer();
            uiTimer.Interval = 1000;
            uiTimer.Tick += delegate { RefreshTray(); if (form.Visible) form.RefreshView(false); };
            uiTimer.Start();

            showHandle = ThreadPool.RegisterWaitForSingleObject(settings.ShowEvent, delegate { try { form.BeginInvoke((MethodInvoker)delegate { ShowWindow(null); }); } catch { } }, null, -1, false);

            IntPtr forceHandle = form.Handle;

            new Thread(delegate() { startupState = Startup.State(); }) { IsBackground = true }.Start();

            RefreshTray();
            Log.Write("started v" + Version + " (" + (Engine.DryRun ? "dry-run, " : "") + "state " + (settings.Enabled ? "ON" : "OFF") + ", WiFi adapter \"" + Engine.CurrentAlias + "\", " + settings.Sites.Count + " websites)");

            // Nothing configured yet (or the list was migrated): open the window so websites can be added right away.
            if (settings.Sites.Count == 0)
            {
                System.Windows.Forms.Timer first = new System.Windows.Forms.Timer();
                first.Interval = 600;
                first.Tick += delegate { first.Stop(); first.Dispose(); ShowWindow(form.TxtSite); };
                first.Start();
            }
            if (settings.FirstRun) tray.ShowBalloonTip(8000, "WiFi Split is running", "Add websites in the window (or right-click this icon). Only those websites will use WiFi.\nLeft-click the icon to switch on or off.", ToolTipIcon.Info);
        }

        ToolStripMenuItem Item(string text, EventHandler onClick)
        {
            ToolStripMenuItem mi = new ToolStripMenuItem(text);
            mi.Click += onClick;
            return mi;
        }

        public void SetSites(List<string> sites) { Engine.SetSites(sites); form.RefreshView(true); }
        public void SetWifiAlias(string alias) { if (alias != Settings.WifiAlias) { Engine.SetWifiAlias(alias); form.RefreshView(true); } }
        public void SetStartup(bool on)
        {
            miStartup.Enabled = false;
            new Thread(delegate() { if (Startup.Set(on)) startupState = Startup.State(); else startupState = -1; }) { IsBackground = true }.Start();
        }

        // Windows still favours WiFi over the other connection: lower WiFi's priority.
        public void FixMetric()
        {
            form.BtnFix.Enabled = false;
            string alias = Engine.CurrentAlias;
            new Thread(delegate()
            {
                bool ok = alias.Length > 0 && NetFix.MakeOtherConnectionPreferred(alias);
                Engine.RecheckNow();
                try
                {
                    form.BeginInvoke((MethodInvoker)delegate
                    {
                        form.BtnFix.Enabled = true;
                        if (!ok) MessageBox.Show(form, "Could not change the connection priority. Run install.cmd as administrator instead.", "WiFi Split", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    });
                }
                catch { }
            }) { IsBackground = true }.Start();
        }

        public void Toggle()
        {
            Engine.SetEnabled(!Engine.IsEnabled);
            RefreshTray();
            form.RefreshView(true);
        }

        public void ShowWindow(Control focus)
        {
            if (!form.Visible) form.RefreshView(true);
            form.Show();
            form.WindowState = FormWindowState.Normal;
            form.Activate();
            if (focus == form.TxtSite) { form.Tabs.SelectedTab = form.TabSites; form.TxtSite.Focus(); }
            else if (focus == form.LstSites) { form.Tabs.SelectedTab = form.TabSites; if (form.LstSites.Items.Count > 0 && form.LstSites.SelectedItems.Count == 0) form.LstSites.SelectedIndex = 0; form.LstSites.Focus(); }
            else if (focus == form.LvRecent) { form.Tabs.SelectedTab = form.TabRecent; if (form.LvRecent.Items.Count > 0 && form.LvRecent.SelectedItems.Count == 0) form.LvRecent.Items[0].Selected = true; form.LvRecent.Focus(); }
        }

        void RefreshMenu()
        {
            Snapshot s = Engine.GetSnapshot();
            miToggle.Checked = s.Enabled;
            miToggle.Text = s.Enabled ? "WiFi Split is ON  (click to turn OFF)" : "WiFi Split is OFF  (click to turn ON)";
            miStartup.Enabled = startupState != -2;
            miStartup.Checked = startupState == 1;
            form.ChkStartup.Checked = startupState == 1;
        }

        void RefreshTray()
        {
            bool on = Engine.IsEnabled;
            tray.Icon = on ? Icons.On : Icons.Off;
            int count = Engine.RouteCount;
            string tip = on ? (count > 0 ? "WiFi Split: ON - " + count + " address" + (count == 1 ? "" : "es") + " via WiFi" : "WiFi Split: ON") : "WiFi Split: OFF";
            if (Engine.WifiPreferred) tip = "WiFi Split: WiFi is preferred over the other connection - open Settings to fix";
            if (tip != lastTip) { tray.Text = tip; lastTip = tip; }
        }

        public void Exit()
        {
            if (Exiting) return;
            Exiting = true;
            uiTimer.Stop();
            tray.Visible = false;
            Engine.Dispose();
            Log.Write("exited");
            Application.Exit();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (showHandle != null) showHandle.Unregister(null);
                if (tray != null) tray.Dispose();
                if (form != null) form.Dispose();
                Engine.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            bool dryRun = Array.IndexOf(args, "--dry-run") >= 0;

            // Is the app already running? Then just pop its window up - no admin prompt needed.
            EventWaitHandle alreadyRunning;
            if (!dryRun && EventWaitHandle.TryOpenExisting("Local\\WiFiSplit_Show", out alreadyRunning))
            {
                try { alreadyRunning.Set(); alreadyRunning.Dispose(); } catch { }
                return;
            }

            if (!IsAdmin && !dryRun)
            {
                // Started without admin rights: hand over to an elevated copy (one UAC prompt).
                try { Process.Start(new ProcessStartInfo(Application.ExecutablePath, "") { UseShellExecute = true, Verb = "runas", WorkingDirectory = System.IO.Path.GetDirectoryName(Application.ExecutablePath) }); }
                catch { }
                return;
            }

            bool created;
            string suffix = dryRun ? "_DryRun" : "";   // dry-run instances don't collide with the installed app
            using (Mutex mutex = new Mutex(true, "Local\\WiFiSplit_App" + suffix, out created))
            {
                if (!created)
                {
                    try { using (EventWaitHandle existing = EventWaitHandle.OpenExisting("Local\\WiFiSplit_Show" + suffix)) existing.Set(); } catch { }
                    return;
                }
                using (EventWaitHandle show = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\WiFiSplit_Show" + suffix))
                {
                    try { Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.BelowNormal; } catch { }
                    Native.MakeDpiAware();
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);

                    Settings settings = new Settings();
                    settings.Dir = PickDataDir();
                    Log.Path = System.IO.Path.Combine(settings.Dir, "log.txt");
                    settings.ShowEvent = show;
                    settings.Load();
                    settings.Save();

                    using (TrayApp app = new TrayApp(settings, new Engine(settings, dryRun)))
                    {
                        Application.Run(app);
                    }
                }
            }
        }

        public static bool IsAdmin
        {
            get
            {
                System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent();
                return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
        }

        // Settings live in ProgramData when the app is installed there, otherwise next to the user's profile.
        static string PickDataDir()
        {
            string pd = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WiFiSplit");
            try
            {
                if (Directory.Exists(pd))
                {
                    string probe = System.IO.Path.Combine(pd, ".probe");
                    System.IO.File.WriteAllText(probe, "x");
                    System.IO.File.Delete(probe);
                    return pd;
                }
            }
            catch { }
            string la = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WiFiSplit");
            try { Directory.CreateDirectory(la); } catch { }
            return la;
        }
    }
#endif

#if CONSOLE
    // Diagnostics build (WiFiSplitTest.exe): used by the installer and for troubleshooting.
    static class SelfTest
    {
        static void P(string s) { Console.WriteLine(s); }

        static IPAddress Gateway(List<Native.MibIpForwardRow2> table, uint ifIndex)
        {
            foreach (Native.MibIpForwardRow2 r in table)
                if (r.PrefixLength == 0 && r.Prefix.IsDefaultV4 && (ifIndex == 0 || r.InterfaceIndex == ifIndex)) return r.NextHop.ToIP();
            return null;
        }

        [STAThread]
        public static void Run(string[] args)
        {
            bool soak = Array.IndexOf(args, "--soak") >= 0;
            if (soak)
            {
                int soakCount = 15000, mode = 1;
                int si = Array.IndexOf(args, "--soak");
                if (args.Length > si + 1) int.TryParse(args[si + 1], out soakCount);
                if (args.Length > si + 2) int.TryParse(args[si + 2], out mode);
                P("soak: " + soakCount + " scans, free mode " + mode + " (0=HeapFree 1=DnsFree-flat 2=never free)");
                List<string> names = new List<string>();
                Native.GetCachedNames(names, mode);
                Process proc = Process.GetCurrentProcess(); proc.Refresh();
                long before = proc.PrivateMemorySize64;
                Stopwatch sw = Stopwatch.StartNew();
                for (int i = 0; i < soakCount; i++) Native.GetCachedNames(names, mode);
                sw.Stop();
                proc.Refresh();
                long mid = proc.PrivateMemorySize64;
                Stopwatch sw2 = Stopwatch.StartNew();
                for (int i = 0; i < soakCount; i++) Native.GetCachedNames(names, mode);
                sw2.Stop();
                proc.Refresh();
                P("phase 1: " + (sw.Elapsed.TotalMilliseconds / soakCount).ToString("F3") + " ms/scan, growth " + ((mid - before) / 1024) + " KB");
                P("phase 2: " + (sw2.Elapsed.TotalMilliseconds / soakCount).ToString("F3") + " ms/scan, growth " + ((proc.PrivateMemorySize64 - mid) / 1024) + " KB  (small = warm-up, big = leak)");
                P("total: private memory " + (before / 1024) + " KB -> " + (proc.PrivateMemorySize64 / 1024) + " KB");
                return;
            }

            List<Native.MibIpForwardRow2> routes = Native.GetRoutes();
            P("admin: " + Program_IsAdmin() + ", 64-bit: " + (IntPtr.Size == 8));
            foreach (string alias in new string[] { "WiFi", "Wi-Fi" })
            {
                uint idx;
                uint st = Native.AliasToIndex(alias, out idx);
                P("adapter \"" + alias + "\": index " + idx + " (status " + st + ")");
            }
            P("default routes:");
            foreach (Native.MibIpForwardRow2 r in routes)
                if (r.PrefixLength == 0) P("  if " + r.InterfaceIndex + "  " + r.Prefix.ToIP() + "/" + r.PrefixLength + " via " + r.NextHop.ToIP() + "  metric " + r.Metric);

            List<string> cached = new List<string>();
            Native.GetCachedNames(cached);
            P("DNS cache: " + cached.Count + " A/AAAA entries; matching names currently cached:");
            foreach (string n in cached) if (n.EndsWith("googlevideo.com") || n.EndsWith("youtube.com") || n.EndsWith("ytimg.com") || n.EndsWith("fbcdn.net") || n.EndsWith("instagram.com") || n.EndsWith("facebook.com") || n.EndsWith("whatsapp.net") || n.EndsWith("whatsapp.com")) P("  " + n);

            foreach (string name in new string[] { "www.youtube.com", "www.instagram.com", "www.facebook.com", "web.whatsapp.com" })
            {
                Stopwatch sw = Stopwatch.StartNew();
                IPAddress[] a = Native.Resolve(name);
                sw.Stop();
                P("resolve " + name + " (" + sw.Elapsed.TotalMilliseconds.ToString("F1") + " ms): " + string.Join(", ", Array.ConvertAll(a, delegate(IPAddress x) { return x.ToString(); })));
            }

            P("recent-domain helper:");
            foreach (string t in new string[] { "www.youtube.com", "a.b.example.co.uk", "music.youtube.com", "1.2.3.4", "x.1.2.3.4.in-addr.arpa", "localhost", "rr1---sn-abc.googlevideo.com" })
                P("  " + t + " -> " + (Engine.RegistrableName(t) ?? "<not a website>"));
            P("wireless adapter detected: " + (Native.DetectWifiAlias() ?? "<none>"));
            List<Native.AdapterInfo> ads = Native.GetAdapters();
            if (ads != null) foreach (Native.AdapterInfo a in ads) P("  adapter if=" + a.Index + " type=" + a.IfType + " oper=" + a.OperStatus + " metrics " + a.Metric4 + "/" + a.Metric6 + "  " + a.Name);
            else P("  GetAdapters failed");

            if (Array.IndexOf(args, "--routetest") >= 0)
            {
                IPAddress gw = Gateway(routes, 0);
                uint ifIndex = 0;
                foreach (Native.MibIpForwardRow2 r in routes) if (r.PrefixLength == 0 && r.Prefix.IsDefaultV4) { ifIndex = r.InterfaceIndex; break; }
                Native.MibIpForwardRow2 row = new Native.MibIpForwardRow2();
                row.InterfaceIndex = ifIndex; row.Prefix = Native.SockAddrInet.FromIP(IPAddress.Parse("192.0.2.123"), 0); row.PrefixLength = 32;
                row.NextHop = Native.SockAddrInet.FromIP(gw, 0); row.ValidLifetime = 0xFFFFFFFF; row.PreferredLifetime = 0xFFFFFFFF; row.Metric = 7; row.Protocol = 3;
                uint st = Native.AddRoute(ref row);
                P("routetest: add 192.0.2.123 via " + gw + " on if " + ifIndex + " -> " + st + " " + Native.Message(st));
                bool found = false; uint metricRead = 0, protoRead = 0;
                foreach (Native.MibIpForwardRow2 r in Native.GetRoutes()) if (r.PrefixLength == 32 && r.Prefix.Family == 2 && r.Prefix.ToIP().ToString() == "192.0.2.123") { found = true; metricRead = r.Metric; protoRead = r.Protocol; }
                P("routetest: visible in table: " + found + ", metric " + metricRead + ", protocol " + protoRead);
                if (st == 0) { st = Native.DeleteRoute(ref row); P("routetest: delete -> " + st + " " + Native.Message(st)); }
                found = false;
                foreach (Native.MibIpForwardRow2 r in Native.GetRoutes()) if (r.PrefixLength == 32 && r.Prefix.Family == 2 && r.Prefix.ToIP().ToString() == "192.0.2.123") found = true;
                P("routetest: gone after delete: " + !found);
            }

            if (Array.IndexOf(args, "--blackholetest") >= 0)
            {
                string target = args.Length > Array.IndexOf(args, "--blackholetest") + 1 ? args[Array.IndexOf(args, "--blackholetest") + 1] : "2001:4860:4860::8888";
                P("blackhole test target: " + target);
                P("  before: " + Ping6(target));
                Native.MibIpForwardRow2 row = new Native.MibIpForwardRow2();
                row.InterfaceIndex = 1; row.Prefix = Native.SockAddrInet.FromIP(IPAddress.Parse(target), 0); row.PrefixLength = 128;
                row.ValidLifetime = 0xFFFFFFFF; row.PreferredLifetime = 0xFFFFFFFF; row.Metric = 7; row.Protocol = 3;
                uint st = Native.AddRoute(ref row);
                P("  add loopback route -> " + st + " " + Native.Message(st));
                if (st != 0)
                {
                    row.InterfaceIndex = 0;
                    foreach (Native.MibIpForwardRow2 r in routes) if (r.PrefixLength == 0 && r.Prefix.IsDefaultV4) { row.InterfaceIndex = r.InterfaceIndex; break; }
                    st = Native.AddRoute(ref row);
                    P("  fallback: on-link route on if " + row.InterfaceIndex + " -> " + st + " " + Native.Message(st));
                }
                if (st == 0)
                {
                    P("  with route: " + Ping6(target));
                    st = Native.DeleteRoute(ref row);
                    P("  delete -> " + st + " " + Native.Message(st));
                    P("  after: " + Ping6(target));
                }
            }
        }

        static string Ping6(string host)
        {
            try
            {
                using (Ping p = new Ping())
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    PingReply r = p.Send(host, 1500);
                    sw.Stop();
                    return r.Status + " in " + sw.ElapsedMilliseconds + " ms";
                }
            }
            catch (Exception ex) { return "ping error: " + ex.Message; }
        }

        static bool Program_IsAdmin()
        {
            System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            try { SelfTest.Run(args); }
            catch (Exception ex) { Console.WriteLine("ERROR: " + ex.Message); Environment.Exit(1); }
        }
    }
#endif
}
