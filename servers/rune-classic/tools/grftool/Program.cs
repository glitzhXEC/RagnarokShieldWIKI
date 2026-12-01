using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using GRF.Core;

class Program
{
    sealed class EntryRef
    {
        public string GrfPath;
        public byte[] RawName;
        public string UnicodePath;
        public string ClientPath;
        public uint Compressed;
        public uint Alignment;
        public uint Decompressed;
        public byte Flags;
        public uint ExactOffset;
        public bool Encrypted;
    }

    static readonly List<EntryRef> Entries = new();
    static readonly List<string> Roots = new();
    static readonly Dictionary<string, EntryRef> Index = new(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<string, byte[]> Cache = new(StringComparer.OrdinalIgnoreCase);
    static readonly object CacheLock = new();
    static byte[] Sbox;
    static Encoding Cp949;
    static long Requests, NotFound;

    static void Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch { }
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        Cp949 = Encoding.GetEncoding(949);

        if (args.Length >= 2 && args[0] == "serve") { Serve(args); return; }
        if (args.Length >= 3 && args[0] == "extract") { Extract(args[1], args[2], args.Length > 3 ? args[3] : null); return; }
        if (args.Length >= 3 && args[0] == "get") { Get(args[1], args[2], args.Length > 3 ? args[3] : null, args.Length > 4 ? args[4] : null); return; }
        if (args.Length >= 3 && args[0] == "find") { Find(args[1], args[2]); return; }
        if (args.Length >= 3 && args[0] == "bysize")
        {
            Load(new[] { args[1] }, null);
            int want = int.Parse(args[2]);
            foreach (var e in Entries.Where(x => x.Decompressed == want))
                Console.WriteLine($"{e.UnicodePath}\tflags={e.Flags}\tcomp={e.Compressed}\talign={e.Alignment}\tdec={e.Decompressed}\toff={e.ExactOffset}");
            return;
        }
        if (args.Length >= 2 && args[0] == "verify")
        {
            Load(new[] { args[1] }, args.Length > 3 ? args[3] : null);
            int limit = args.Length > 2 ? int.Parse(args[2]) : 500;
            var rnd = new Random(1);
            var sample = Entries.OrderBy(_ => rnd.Next()).Take(limit).ToList();
            int ok = 0, bad = 0;
            foreach (var e in sample)
            {
                try
                {
                    var d = GetData(e);
                    if (d.Length == e.Decompressed) ok++;
                    else { bad++; Console.WriteLine($"BAD {e.UnicodePath}: {d.Length} != {e.Decompressed}"); }
                }
                catch (Exception ex)
                {
                    bad++;
                    Console.WriteLine($"ERR {e.UnicodePath}: {ex.Message}");
                }
            }
            Console.WriteLine($"verify {args[1]}: ok={ok} bad={bad} sampled={sample.Count}/{Entries.Count}");
            return;
        }
        if (args.Length >= 3 && args[0] == "pathinfo") { PathInfo(args[1], args[2]); return; }
        if (args.Length >= 3 && args[0] == "aliascheck") { AliasCheck(args[1], args[2]); return; }
        if (args.Length >= 3 && args[0] == "offinfo")
        {
            Load(new[] { args[1] }, null);
            uint want = uint.Parse(args[2]);
            uint lo = want >= 8 ? want - 8 : 0;
            uint hi = want <= uint.MaxValue - 8 ? want + 8 : uint.MaxValue;
            foreach (var e in Entries.Where(x => x.ExactOffset >= lo && x.ExactOffset <= hi))
                Console.WriteLine($"off={e.ExactOffset} exact={e.ExactOffset == want} flags={e.Flags} comp={e.Compressed} dec={e.Decompressed} path={e.UnicodePath}");
            return;
        }
        if (args.Length >= 2 && args[0] == "keys") { TestKeys(args[1]); return; }
        if (args.Length >= 3 && args[0] == "findperm") { FindPerm(args[1], args[2]); return; }
        if (args.Length >= 3 && args[0] == "rle") { RleTest(args[1], args[2], args.Length > 3 ? args[3] : null); return; }

        Load(args.Take(1).ToArray(), null);
        Console.WriteLine("entries=" + Entries.Count + " keys=" + Index.Count);
    }

    // ---------- loading / decryption ----------

    static string FindSbox()
    {
        var envSbox = Environment.GetEnvironmentVariable("RUNE_SBOX");
        var candidates = new[]
        {
            envSbox,
            Path.Combine(Directory.GetCurrentDirectory(), "rune_grf_sbox.bin"),
            Path.Combine(AppContext.BaseDirectory, "rune_grf_sbox.bin"),
        };
        return candidates.FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p));
    }

    static bool IsEncryptedFile(string file)
    {
        var name = Path.GetFileName(file).ToLowerInvariant();
        return name == "data.grf" || name == "patch.grf";
    }

    static void Load(string[] files, string sboxPath)
    {
        var sbox = sboxPath ?? FindSbox();
        if (sbox != null)
        {
            Sbox = File.ReadAllBytes(sbox);
            if (Sbox.Length != 256) throw new Exception("S-box must be 256 bytes");
        }

        foreach (var f in files)
        {
            if (!File.Exists(f)) { Console.WriteLine("missing " + f); continue; }
            var dir = Path.GetDirectoryName(Path.GetFullPath(f));
            if (!string.IsNullOrEmpty(dir) && !Roots.Contains(dir, StringComparer.OrdinalIgnoreCase))
                Roots.Add(dir);
            var list = ReadRawEntries(f);
            bool enc = IsEncryptedFile(f);
            int added = 0;
            foreach (var e in list)
            {
                e.Encrypted = enc;
                Entries.Add(e);
                var unicodeKey = e.UnicodePath.ToLowerInvariant();
                var clientKey = e.ClientPath.ToLowerInvariant();
                if (!Index.ContainsKey(unicodeKey)) { Index[unicodeKey] = e; added++; }
                if (!Index.ContainsKey(clientKey)) Index[clientKey] = e;
            }
            Console.WriteLine($"loaded {f}: {list.Count} entries ({added} new) encrypted={enc}");
        }
    }

    // Rune GRF 2.0: header[30] is relative to the end of the 46-byte header.
    // The table is a zlib stream; each record is name\0 + comp + align + dec + flags + offset.
    static List<EntryRef> ReadRawEntries(string grfPath)
    {
        var list = new List<EntryRef>();
        using var fs = new FileStream(grfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var hdr = new byte[46];
        fs.ReadExactly(hdr, 0, 46);
        var magic = Encoding.ASCII.GetString(hdr, 0, 15);
        if (magic != "Master of Magic") throw new Exception("not a GRF: " + grfPath);

        uint fto = BitConverter.ToUInt32(hdr, 30);
        uint version = BitConverter.ToUInt32(hdr, 42);
        if (version != 0x200) Console.WriteLine($"WARN {grfPath}: GRF version 0x{version:X}, assuming v2 table layout");

        fs.Position = (long)fto + 46;
        var sz = new byte[8];
        fs.ReadExactly(sz, 0, 8);
        uint compressed = BitConverter.ToUInt32(sz, 0);
        uint uncompressed = BitConverter.ToUInt32(sz, 4);
        if (compressed == 0 || compressed > 256 * 1024 * 1024)
            throw new Exception($"invalid table size {compressed} in {grfPath}");

        var cbuf = new byte[compressed];
        fs.ReadExactly(cbuf, 0, cbuf.Length);
        byte[] table;
        using (var ms = new MemoryStream(cbuf))
        using (var z = new ZLibStream(ms, CompressionMode.Decompress))
        using (var output = new MemoryStream((int)Math.Min(uncompressed, int.MaxValue)))
        {
            z.CopyTo(output);
            table = output.ToArray();
        }

        int pos = 0;
        while (pos < table.Length)
        {
            int nul = Array.IndexOf(table, (byte)0, pos);
            if (nul < 0 || nul + 18 > table.Length) break;
            var raw = new byte[nul - pos];
            if (raw.Length > 0) Buffer.BlockCopy(table, pos, raw, 0, raw.Length);
            uint sc = BitConverter.ToUInt32(table, nul + 1);
            uint sa = BitConverter.ToUInt32(table, nul + 5);
            uint sd = BitConverter.ToUInt32(table, nul + 9);
            byte flags = table[nul + 13];
            uint offv = BitConverter.ToUInt32(table, nul + 14);
            pos = nul + 1 + 17;

            if (raw.Length == 0 || (flags & 1) == 0) continue;
            list.Add(new EntryRef
            {
                GrfPath = grfPath,
                RawName = raw,
                UnicodePath = SafeCp949(raw),
                ClientPath = Encoding.Latin1.GetString(raw),
                Compressed = sc,
                Alignment = sa,
                Decompressed = sd,
                Flags = flags,
                ExactOffset = offv + 46
            });
        }
        return list;
    }

    static string SafeCp949(byte[] raw)
    {
        try { return Cp949.GetString(raw); }
        catch { return Encoding.Latin1.GetString(raw); }
    }

    static byte[] Prga(byte[] data, int size)
    {
        var a = (byte[])Sbox.Clone();
        int i = size & 255;
        int j = 0;
        for (int k = 0; k < data.Length; k++)
        {
            i = (i + 1) & 255;
            j = (j + a[i]) & 255;
            byte t = a[i]; a[i] = a[j]; a[j] = t;
            data[k] ^= a[(a[i] + a[j]) & 255];
        }
        return data;
    }

    static byte[] Inflate(byte[] zlibData, int expected)
    {
        using var input = new MemoryStream(zlibData);
        using var z = new ZLibStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream(Math.Max(expected, 1024));
        z.CopyTo(output);
        return output.ToArray();
    }

    static byte[] GetData(EntryRef e)
    {
        if (e.Decompressed == 0) return Array.Empty<byte>();

        var cacheKey = e.GrfPath + "|" + e.ExactOffset;
        lock (CacheLock)
        {
            if (Cache.TryGetValue(cacheKey, out var cached)) return cached;
        }

        byte[] raw;
        using (var fs = new FileStream(e.GrfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            fs.Position = e.ExactOffset;
            raw = new byte[e.Compressed];
            int read = 0;
            while (read < raw.Length)
            {
                int n = fs.Read(raw, read, raw.Length - read);
                if (n == 0) break;
                read += n;
            }
            if (read < raw.Length) Array.Resize(ref raw, read);
        }

        byte[] data;
        if (e.Encrypted)
        {
            if (Sbox == null) throw new Exception("S-box not loaded");
            data = Prga(raw, (int)e.Decompressed);
            if (data.Length > 0 && data[0] == 0x78)
                data = Inflate(data, (int)e.Decompressed);
        }
        else
        {
            data = raw;
            if (data.Length > 0 && data[0] == 0x78)
                data = Inflate(data, (int)e.Decompressed);
        }

        if (e.Decompressed > 0 && data.Length != e.Decompressed)
            Console.WriteLine($"WARN size {e.UnicodePath}: got {data.Length}, expected {e.Decompressed}");

        if (data.Length <= 2 * 1024 * 1024)
        {
            lock (CacheLock)
            {
                if (Cache.Count > 512) Cache.Clear();
                Cache[cacheKey] = data;
            }
        }
        return data;
    }

    static string Resolve(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var p = Uri.UnescapeDataString(raw).Replace('/', '\\').TrimStart('\\');
        return Index.ContainsKey(p) ? p : null;
    }

    static string ResolveDisk(string raw)
    {
        if (Roots.Count == 0 || string.IsNullOrWhiteSpace(raw)) return null;
        var rel = Uri.UnescapeDataString(raw).Replace('/', '\\').TrimStart('\\');
        if (rel.Contains("..", StringComparison.Ordinal)) return null;
        foreach (var root in Roots)
        {
            var rootFull = Path.GetFullPath(root).TrimEnd('\\') + "\\";
            var full = Path.GetFullPath(Path.Combine(rootFull, rel));
            if (!full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)) continue;
            if (File.Exists(full)) return full;
        }
        return null;
    }

    static string ContentTypeFor(string path)
    {
        return Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".mp3" => "audio/mpeg",
            ".wav" => "audio/wav",
            ".ogg" => "audio/ogg",
            ".otf" => "font/otf",
            ".ttf" => "font/ttf",
            ".png" => "image/png",
            ".jpg" or ".jpeg" => "image/jpeg",
            ".bmp" => "image/bmp",
            ".txt" => "text/plain",
            _ => "application/octet-stream"
        };
    }

    // ---------- HTTP remote client ----------

    static void Serve(string[] args)
    {
        var grfFiles = new List<string>();
        int port = 8080;
        string sbox = null;
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] == "--port" && i + 1 < args.Length) { port = int.Parse(args[++i]); continue; }
            if (args[i] == "--sbox" && i + 1 < args.Length) { sbox = args[++i]; continue; }
            grfFiles.Add(args[i]);
        }
        Load(grfFiles.ToArray(), sbox);

        var listener = new HttpListener();
        listener.Prefixes.Add($"http://localhost:{port}/");
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        Console.WriteLine($"GRF server on http://localhost:{port}/ ({Entries.Count} entries, {Index.Count} keys, encrypted={Sbox != null})");

        while (true)
        {
            var ctx = listener.GetContext();
            ThreadPool.QueueUserWorkItem(_ => Handle(ctx));
        }
    }

    static void Handle(HttpListenerContext ctx)
    {
        try
        {
            var req = ctx.Request;
            var res = ctx.Response;
            res.Headers["Access-Control-Allow-Origin"] = "*";
            res.Headers["Access-Control-Allow-Headers"] = "Content-Type";
            res.Headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS";
            if (req.HttpMethod == "OPTIONS") { res.StatusCode = 204; res.Close(); return; }

            Interlocked.Increment(ref Requests);

            if (req.Url.AbsolutePath == "/__stats")
            {
                Write(res, JsonSerializer.Serialize(new
                {
                    entries = Entries.Count,
                    keys = Index.Count,
                    requests = Interlocked.Read(ref Requests),
                    notFound = Interlocked.Read(ref NotFound)
                }), "application/json");
                return;
            }

            if (req.HttpMethod == "POST")
            {
                using var ms = new MemoryStream();
                req.InputStream.CopyTo(ms);
                var body = Encoding.UTF8.GetString(ms.ToArray());

                if (req.Url.AbsolutePath.TrimEnd('/').EndsWith("/batch"))
                {
                    var result = new Dictionary<string, string>();
                    using var doc = JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("files", out var files))
                    {
                        foreach (var f in files.EnumerateArray())
                        {
                            var name = f.GetString();
                            var key = Resolve(name);
                            if (key != null)
                            {
                                try { result[name] = Convert.ToBase64String(GetData(Index[key])); }
                                catch (Exception ex) { Console.WriteLine("batch err " + name + ": " + ex.Message); }
                            }
                            else
                            {
                                var disk = ResolveDisk(name);
                                if (disk != null)
                                {
                                    try { result[name] = Convert.ToBase64String(File.ReadAllBytes(disk)); }
                                    catch (Exception ex) { Console.WriteLine("batch disk err " + name + ": " + ex.Message); }
                                }
                            }
                        }
                    }
                    Write(res, JsonSerializer.Serialize(result), "application/json");
                    return;
                }

                string filter = "";
                foreach (var part in body.Split('&'))
                {
                    var kv = part.Split('=', 2);
                    if (kv.Length == 2 && kv[0] == "filter") filter = Uri.UnescapeDataString(kv[1].Replace('+', ' '));
                }
                var sb = new StringBuilder();
                try
                {
                    var re = new Regex(filter, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2));
                    var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    int n = 0;
                    foreach (var e in Entries)
                    {
                        if (!seen.Add(e.ClientPath)) continue;
                        if (re.IsMatch(e.UnicodePath) || re.IsMatch(e.ClientPath))
                        {
                            sb.Append(e.ClientPath).Append('\n');
                            if (++n >= 20000) break;
                        }
                    }
                }
                catch (Exception ex) { Console.WriteLine("regex err: " + ex.Message); }
                WriteLatin1(res, sb.ToString(), "text/plain; charset=ISO-8859-1");
                return;
            }

            var rawPath = req.Url.AbsolutePath;
            var resolved = Resolve(rawPath);
            if (resolved == null)
            {
                // BGM, System/Font and other files the client keeps next to the
                // GRFs are served from disk when they are not inside a GRF.
                var disk = ResolveDisk(rawPath);
                if (disk != null)
                {
                    var bytes = File.ReadAllBytes(disk);
                    res.StatusCode = 200;
                    res.ContentType = ContentTypeFor(disk);
                    res.ContentLength64 = bytes.Length;
                    res.OutputStream.Write(bytes, 0, bytes.Length);
                    res.Close();
                    return;
                }

                Interlocked.Increment(ref NotFound);
                var shown = Uri.UnescapeDataString(rawPath);
                Console.WriteLine("404 " + shown);
                res.StatusCode = 404;
                Write(res, "not found: " + rawPath, "text/plain");
                return;
            }
            var data = GetData(Index[resolved]);
            res.StatusCode = 200;
            res.ContentType = "application/octet-stream";
            res.ContentLength64 = data.Length;
            res.OutputStream.Write(data, 0, data.Length);
            res.Close();
        }
        catch (Exception ex)
        {
            try { ctx.Response.StatusCode = 500; Write(ctx.Response, ex.Message, "text/plain"); } catch { }
        }
    }

    static void Write(HttpListenerResponse res, string text, string type)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        res.ContentType = type;
        res.ContentLength64 = bytes.Length;
        res.OutputStream.Write(bytes, 0, bytes.Length);
        res.Close();
    }

    static void WriteLatin1(HttpListenerResponse res, string text, string type)
    {
        var bytes = Encoding.Latin1.GetBytes(text);
        res.ContentType = type;
        res.ContentLength64 = bytes.Length;
        res.OutputStream.Write(bytes, 0, bytes.Length);
        res.Close();
    }

    // ---------- CLI helpers ----------

    static void Get(string grfPath, string contains, string outPath, string sbox)
    {
        Load(new[] { grfPath }, sbox);
        var hit = Entries.FirstOrDefault(e => e.UnicodePath.Contains(contains, StringComparison.OrdinalIgnoreCase))
                  ?? Entries.First(e => e.ClientPath.Contains(contains, StringComparison.OrdinalIgnoreCase));
        var data = GetData(hit);
        if (outPath != null) File.WriteAllBytes(outPath, data);
        Console.WriteLine($"{hit.UnicodePath} flags={hit.Flags} comp={hit.Compressed} dec={hit.Decompressed} got={data.Length} head={BitConverter.ToString(data.Take(8).ToArray())}");
    }

    static void Extract(string grfPath, string outDir, string sbox)
    {
        Load(new[] { grfPath }, sbox);
        Directory.CreateDirectory(outDir);
        int n = 0, errors = 0;
        var written = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var outRoot = Path.GetFullPath(outDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        foreach (var e in Entries)
        {
            if (!written.Add(e.UnicodePath)) continue;
            try
            {
                var rel = e.UnicodePath.Replace('/', '\\').TrimStart('\\');
                var dest = Path.GetFullPath(Path.Combine(outRoot, rel));
                if (!dest.StartsWith(outRoot, StringComparison.OrdinalIgnoreCase))
                {
                    errors++;
                    if (errors < 10) Console.WriteLine("SKIP unsafe path: " + e.UnicodePath);
                    continue;
                }
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                File.WriteAllBytes(dest, GetData(e));
                if (++n % 5000 == 0) Console.WriteLine($"{n}/{Entries.Count}");
            }
            catch (Exception ex)
            {
                errors++;
                if (errors < 10) Console.WriteLine("ERR " + e.UnicodePath + ": " + ex.Message);
            }
        }
        Console.WriteLine($"done {n} files, {errors} errors");
    }

    static void Find(string grfPath, string needle)
    {
        Load(new[] { grfPath }, null);
        foreach (var e in Entries.Where(x => x.UnicodePath.Contains(needle, StringComparison.OrdinalIgnoreCase)))
            Console.WriteLine($"{e.UnicodePath} flags={e.Flags} comp={e.Compressed} off={e.ExactOffset} align={e.Alignment} dec={e.Decompressed}");
    }

    static void PathInfo(string grfPath, string needle)
    {
        Load(new[] { grfPath }, null);
        foreach (var e in Entries.Where(x => x.UnicodePath.Contains(needle, StringComparison.OrdinalIgnoreCase)).Take(5))
        {
            Console.WriteLine("path     : " + e.UnicodePath);
            Console.WriteLine("codepoint: " + string.Join(" ", e.UnicodePath.Select(c => ((int)c).ToString("X4"))));
            Console.WriteLine("cp949    : " + BitConverter.ToString(e.RawName));
            Console.WriteLine("latin1   : " + BitConverter.ToString(Encoding.Latin1.GetBytes(e.UnicodePath)));
            Console.WriteLine("client   : " + e.ClientPath);
            Console.WriteLine();
        }
    }

    static void AliasCheck(string grfPath, string needle)
    {
        Load(new[] { grfPath }, null);
        foreach (var e in Entries.Where(x => x.UnicodePath.Contains(needle, StringComparison.OrdinalIgnoreCase)).Take(10))
        {
            var unicodeKey = e.UnicodePath.ToLowerInvariant();
            var clientKey = e.ClientPath.ToLowerInvariant();
            Console.WriteLine($"raw      : {e.UnicodePath}");
            Console.WriteLine($"client   : {e.ClientPath}");
            Console.WriteLine($"unicode? : {Index.ContainsKey(unicodeKey)} -> {(Index.TryGetValue(unicodeKey, out var u) ? u.UnicodePath : "-")}");
            Console.WriteLine($"client?  : {Index.ContainsKey(clientKey)} -> {(Index.TryGetValue(clientKey, out var c) ? c.UnicodePath : "-")}");
            Console.WriteLine();
        }
    }

    // ---------- legacy probes kept for the investigation record ----------

    static void TestKeys(string grfPath)
    {
        var baseDir = Path.GetDirectoryName(grfPath);
        byte[] Read(string name) => File.ReadAllBytes(Path.Combine(baseDir, name));
        byte[] Cat(byte[] a, byte[] b) { var r = new byte[a.Length + b.Length]; Buffer.BlockCopy(a, 0, r, 0, a.Length); Buffer.BlockCopy(b, 0, r, a.Length, b.Length); return r; }

        var rune = Read("Rune.dat");
        var k1 = Read("key.dat");
        var k2 = Read("key2.dat");
        var lic = Read("gepard.license");

        var cands = new Dictionary<string, byte[]>
        {
            ["rune+k2"] = Cat(rune, k2), ["rune+k1"] = Cat(rune, k1),
            ["seed0+k2"] = Cat(new byte[4], k2), ["seed0+k1"] = Cat(new byte[4], k1),
            ["k2"] = k2, ["k1"] = k1, ["lic0..260"] = lic.Take(260).ToArray(),
            ["lic256..516"] = lic.Skip(256).Take(260).ToArray(),
        };

        var grf = new GrfHolder(grfPath);
        var entries = grf.FileTable.Entries.Where(e => e.RelativePath.ToLowerInvariant().Contains("cursors.spr")).ToList();
        Console.WriteLine("graph entries: " + entries.Count + " / " + grf.FileTable.Entries.Count);
        foreach (var e in entries.Take(1))
            Console.WriteLine($"flags={e.Flags} off={e.FileExactOffset} comp={e.SizeCompressed} dec={e.SizeDecompressed}");
        foreach (var kv in cands)
        {
            grf.Header.EncryptionKey = kv.Value;
            grf.Header.IsEncrypted = true;
            foreach (var e in entries.Take(1))
            {
                try
                {
                    var d = e.GetDecompressedData();
                    Console.WriteLine($"{kv.Key}: OK len={d.Length} head={BitConverter.ToString(d.Take(8).ToArray())}");
                }
                catch (Exception ex) { Console.WriteLine($"{kv.Key}: {ex.Message}"); }
            }
        }
    }

    static void FindPerm(string dumpPath, string grfPath)
    {
        var data = File.ReadAllBytes(dumpPath);
        var grf = new GrfHolder(grfPath);
        var entry = grf.FileTable.Entries.First(e => e.RelativePath.ToLowerInvariant().Contains("cursors.spr"));
        Console.WriteLine($"dump={data.Length} grfEntry={entry.RelativePath}");
        var seen = new int[256];
        int stamp = 0, hits = 0;
        for (int off = 0; off <= data.Length - 256; off++)
        {
            stamp++;
            bool ok = true;
            for (int k = 0; k < 256; k++)
            {
                byte b = data[off + k];
                if (seen[b] == stamp) { ok = false; break; }
                seen[b] = stamp;
            }
            if (!ok) continue;
            hits++;
            uint prev = off >= 4 ? BitConverter.ToUInt32(data, off - 4) : 0;
            var sbox = new byte[256];
            Buffer.BlockCopy(data, off, sbox, 0, 256);
            var dir = Path.GetDirectoryName(dumpPath) ?? ".";
            var path = Path.Combine(dir, $"perm_{hits:D3}.bin");
            File.WriteAllBytes(path, sbox);
            Console.WriteLine($"PERM #{hits} off={off} prev={prev:X8} -> {path}");
            if (hits >= 200) return;
        }
    }

    static void RleTest(string grfPath, string name, string outPath)
    {
        var grf = new GrfHolder(grfPath);
        var key = name.ToLowerInvariant().Replace('/', '\\');
        var e = (name == "--first")
            ? grf.FileTable.Entries.First(x => x.RelativePath.EndsWith(".spr", StringComparison.OrdinalIgnoreCase))
            : (grf.FileTable.Entries.FirstOrDefault(x => x.RelativePath.ToLowerInvariant() == key)
               ?? grf.FileTable.Entries.First(x => x.RelativePath.ToLowerInvariant().Contains(key)));
        Console.WriteLine($"{e.RelativePath} flags={e.Flags} off={e.FileExactOffset} align={e.SizeCompressedAlignment} comp={e.SizeCompressed} dec={e.SizeDecompressed} cycle={e.Cycle}");
        using var fs = File.OpenRead(grfPath);
        fs.Position = e.FileExactOffset;
        var raw = new byte[e.SizeCompressedAlignment];
        int read = 0;
        while (read < raw.Length) { int n = fs.Read(raw, read, raw.Length - read); if (n == 0) break; read += n; }
        Console.WriteLine("raw head " + BitConverter.ToString(raw.Take(12).ToArray()));
        if (outPath != null) File.WriteAllBytes(outPath, raw);
    }
}
