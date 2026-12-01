using System;
using System.Collections.Concurrent;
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
        public long ExactOffset;
        public bool Encrypted;
        public bool GrfEditor;
    }

    static readonly List<EntryRef> Entries = new();
    static readonly List<string> Roots = new();
    static readonly Dictionary<string, EntryRef> Index = new(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<string, byte[]> Cache = new(StringComparer.OrdinalIgnoreCase);
    static readonly object CacheLock = new();
    static byte[] Sbox;
    static byte[] GrfKeyBox;        // derived 256-byte GRF Editor S-box
    static uint GrfKeyBoxCrc;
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
        if (args.Length >= 4 && args[0] == "dumpraw") { DumpRaw(args[1], args[2], args[3]); return; }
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
            int ok = 0, bad = 0, crypted = 0;
            foreach (var e in sample)
            {
                // GRF flag bits 0x02/0x04 mark file contents that need the server's
                // per-file content cipher (grf.dll calls it DesDecrypt/GrfEditorDecrypt).
                // Those bytes are encrypted by design, so they are reported apart
                // from genuinely bad data instead of being called corrupt.
                if ((e.Flags & 6) != 0) { crypted++; continue; }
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
            Console.WriteLine($"verify {args[1]}: ok={ok} bad={bad} skipped_crypted={crypted} sampled={sample.Count}/{Entries.Count}");
            return;
        }
        if (args.Length >= 3 && args[0] == "pathinfo") { PathInfo(args[1], args[2]); return; }
        if (args.Length >= 3 && args[0] == "verifycrypt") { VerifyCrypt(args[1], args.Length > 2 ? int.Parse(args[2]) : 200); return; }
        if (args.Length >= 3 && args[0] == "aliascheck") { AliasCheck(args[1], args[2]); return; }
        if (args.Length >= 3 && args[0] == "offinfo")
        {
            Load(new[] { args[1] }, null);
            uint want = uint.Parse(args[2]);
            foreach (var e in Entries.Where(x => x.ExactOffset >= want - 8 && x.ExactOffset <= want + 8))
                Console.WriteLine($"off={e.ExactOffset} exact={e.ExactOffset == want} flags={e.Flags} comp={e.Compressed} dec={e.Decompressed} path={e.UnicodePath}");
            return;
        }
        if (args.Length >= 3 && args[0] == "keys") { TestKeys(args[1]); return; }
        if (args.Length >= 4 && args[0] == "keyhunt") { KeyHunt(args[1], args[2], args[3], args.Length > 4 ? args[4] : null); return; }
        if (args.Length >= 4 && args[0] == "keyhunt2") { KeyHuntPerm(args[1], args[2], args[3], args.Length > 4 ? args[4] : null); return; }
        if (args.Length >= 3 && args[0] == "findperm") { FindPerm(args[1], args[2]); return; }
        if (args.Length >= 2 && args[0] == "rle") { RleTest(args[1], args[2], args.Length > 3 ? args[3] : null); return; }

        if (args.Length >= 3 && args[0] == "resolve")
        {
            // Debug: how would a browser request path resolve against the index?
            Load(new[] { args[1] }, null);
            var raw = Uri.UnescapeDataString(args[2]).Replace('/', '\\').TrimStart('\\');
            Console.WriteLine("decoded: " + raw);
            Console.WriteLine("direct : " + Index.ContainsKey(raw));
            var bytes = new byte[raw.Length];
            for (int i = 0; i < raw.Length; i++) bytes[i] = (byte)(raw[i] & 0xFF);
            var cp = SafeCp949(bytes);
            Console.WriteLine("cp949  : " + cp);
            Console.WriteLine("hit    : " + Index.ContainsKey(cp));
            var lat = Encoding.Latin1.GetString(bytes);
            Console.WriteLine("latin1 : " + lat);
            Console.WriteLine("hit    : " + Index.ContainsKey(lat));
            // show a few keys that contain the last component
            var tail = raw.Split('\\').Last();
            foreach (var k in Index.Keys.Where(k => k.EndsWith(tail, StringComparison.OrdinalIgnoreCase)).Take(3))
                Console.WriteLine("key?   : " + k);
            return;
        }

        if (args.Length >= 2 && args[0] == "probe")
        {
            // Which DES variant turns a ciphered entry into a zlib stream (0x78)?
            Load(new[] { args[1] }, null);
            var key = GrfKey(args[1]);
            var keyRev = (byte[])key.Clone();
            Array.Reverse(keyRev);
            var hits = new int[4];
            int tried = 0, gravity = 0;
            using var pfs = new FileStream(args[1], FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            foreach (var e in Entries.Where(x => (x.Flags & 6) != 0).Take(400))
            {
                if (e.Compressed < 8) continue;
                var raw = new byte[8];
                pfs.Position = e.ExactOffset;
                int got = 0;
                while (got < 8) { int n = pfs.Read(raw, got, 8 - got); if (n == 0) break; got += n; }
                if (got < 8) continue;
                for (int v = 0; v < 4; v++)
                {
                    var b = (byte[])raw.Clone();
                    bool le = (v % 2) == 1;
                    if (le) Array.Reverse(b);
                    Des.Decrypt(b, (v >= 2) ? keyRev : key);
                    if (le) Array.Reverse(b);
                    if (b[0] == 0x78) hits[v]++;
                }
                tried++;
                var g = (byte[])raw.Clone();
                GravityDes.DecodeBlock(g, 0);
                if (g[0] == 0x78) gravity++;
            }
            Console.WriteLine($"probe entries={tried} BE/key={hits[0]} LE/key={hits[1]} BE/keyRev={hits[2]} LE/keyRev={hits[3]} gravity={gravity}");
            return;
        }

        Load(args.Take(1).ToArray(), null);
        Console.WriteLine("entries=" + Entries.Count + " keys=" + Index.Count);
    }

    // ---------- loading / decryption ----------

    static string FindSbox()
    {
        var candidates = new[]
        {
            Environment.GetEnvironmentVariable("RUNE_SBOX"),
            Path.Combine(Directory.GetCurrentDirectory(), "rune_grf_sbox.bin"),
            Path.Combine(AppContext.BaseDirectory, "rune_grf_sbox.bin"),
        };
        return candidates.FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p));
    }

    // ---- GRF Editor whole-file encryption key ----
    //
    // retro_data.grf / retro_costume.grf are encrypted with GRF Editor's keyed
    // PRGA. The GRF only stores CRC32(S-box) in `__encryption.info`; the key
    // itself ships inside the client's cps.dll (offset 0x296A4, 260 bytes:
    // int32 seed + 256 obfuscated S-box bytes). Derivation:
    //     sbox[i] = blob[4+i] ^ (seed & 0xFF);  seed = unchecked(seed * 47)
    // which yields a permutation of 0..255 and CRC32 = 0xF9C38A6D, exactly the
    // value in `__encryption.info` and in RoRe_v6\enc.info.
    static string FindGrfEditorKey()
    {
        var candidates = new[]
        {
            Environment.GetEnvironmentVariable("RORE_GRF_KEY"),
            Path.Combine(Directory.GetCurrentDirectory(), "rore_grf_key.bin"),
            Path.Combine(AppContext.BaseDirectory, "rore_grf_key.bin"),
        };
        return candidates.FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p));
    }

    static void LoadGrfEditorKey(string path)
    {
        if (path == null || !File.Exists(path)) return;
        var blob = File.ReadAllBytes(path);
        if (blob.Length < 260) { Console.WriteLine($"WARN grf-editor key {path}: {blob.Length} bytes, need 260"); return; }
        int seed = BitConverter.ToInt32(blob, 0);
        var box = new byte[256];
        int n = seed;
        for (int i = 0; i < 256; i++)
        {
            box[i] = (byte)(blob[4 + i] ^ (n & 0xFF));
            n = unchecked(n * 47);
        }
        GrfKeyBox = box;
        GrfKeyBoxCrc = Crc32(box);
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
        LoadGrfEditorKey(FindGrfEditorKey());

        foreach (var f in files)
        {
            if (!File.Exists(f)) { Console.WriteLine("missing " + f); continue; }
            var dir = Path.GetDirectoryName(Path.GetFullPath(f));
            if (!string.IsNullOrEmpty(dir) && !Roots.Contains(dir, StringComparer.OrdinalIgnoreCase))
                Roots.Add(dir);
            var list = ReadRawEntries(f, out var grfVersion);
            // Rune's PRGA-encrypted data.grf/patch.grf are v2. A v3 ("Event Horizon")
            // table is DES-encrypted at most, never PRGA-encrypted, and RoRe's
            // data.grf is a plain v3 container whose entries are ordinary zlib.
            bool enc = grfVersion == 0x300 ? false : IsEncryptedFile(f);

            // GRF Editor whole-file encryption: the container carries
            // `__encryption.info` (4-byte CRC32 of the S-box) and every other
            // entry's contents are PRGA-ciphered.
            bool grfEditor = false;
            var info = list.FirstOrDefault(x => Path.GetFileName(x.UnicodePath).Equals("__encryption.info", StringComparison.OrdinalIgnoreCase));
            if (info != null && GrfKeyBox != null)
            {
                try
                {
                    var crcBytes = Inflate(ReadRawEntry(info), 4);
                    if (crcBytes.Length >= 4)
                    {
                        uint want = BitConverter.ToUInt32(crcBytes, 0);
                        grfEditor = want == GrfKeyBoxCrc;
                        Console.WriteLine($"grf-editor encryption: __encryption.info crc={want:X8} key crc={GrfKeyBoxCrc:X8} match={grfEditor}");
                        if (!grfEditor)
                            Console.WriteLine($"WARN {f}: contents are GRF-Editor encrypted with a different key (crc {want:X8})");
                    }
                }
                catch (Exception ex) { Console.WriteLine($"WARN {f}: cannot read __encryption.info: {ex.Message}"); }
            }

            int added = 0;
            foreach (var e in list)
            {
                e.Encrypted = enc;
                e.GrfEditor = grfEditor && !ReferenceEquals(e, info);
                Entries.Add(e);
                var unicodeKey = e.UnicodePath.ToLowerInvariant();
                var clientKey = e.ClientPath.ToLowerInvariant();
                if (!Index.ContainsKey(unicodeKey)) { Index[unicodeKey] = e; added++; }
                if (!Index.ContainsKey(clientKey)) Index[clientKey] = e;
            }
            Console.WriteLine($"loaded {f}: {list.Count} entries ({added} new) encrypted={enc} grfEditor={grfEditor}");
        }
    }

    // Both versions share the 46-byte (0x2E) header measured on the real files:
    //   0x00 magic[16]   "Master of Magic\0"      (v2)
    //                    "Event Horizon\0" 63 00  (v3, two extra bytes)
    //   0x10 key[14]     header key, 01 02 .. 0E
    //   0x1E table ptr   v2: u32, v3: u64 - relative to the end of the header (0x2E)
    //   0x26 file count  u32 - v3: exact record count, v2: count including folders
    //   0x2A version     u32 - 0x200 = v2, 0x300 = v3
    static List<EntryRef> ReadRawEntries(string grfPath, out uint version)
    {
        var list = new List<EntryRef>();
        using var fs = new FileStream(grfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var hdr = new byte[46];
        fs.ReadExactly(hdr, 0, 46);
        var magic = Encoding.ASCII.GetString(hdr, 0, 15);
        bool okMagic = magic == "Master of Magic" || magic.StartsWith("Event Horizon", StringComparison.Ordinal);
        if (!okMagic) throw new Exception("not a GRF: " + grfPath);

        version = BitConverter.ToUInt32(hdr, 42);
        if (version == 0x300) return ReadV3Entries(fs, hdr, grfPath);
        if (version != 0x200) Console.WriteLine($"WARN {grfPath}: GRF version 0x{version:X}, assuming v2 table layout");

        // ---- v2: unchanged ----
        // header[30] is relative to the end of the 46-byte header.
        // The table is a zlib stream; each record is name\0 + comp + align + dec + flags + offset.
        uint fto = BitConverter.ToUInt32(hdr, 30);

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
            if (nul < 0 || nul + 17 > table.Length) break;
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

    // ---- v3 ("Event Horizon") ----
    //
    // Measured on data.grf / retro_data.grf / retro_costume.grf:
    //  * table pointer is a u64 at 0x1E, relative to 0x2E (same base as v2).
    //  * the table region starts with a u32 that is 0 in every RoRe file, then
    //    the usual compressed/uncompressed u32 pair, then the zlib stream.
    //    Inflating that stream yields exactly the declared uncompressed size,
    //    so the 4-byte prefix is real and the sizes sit at ptr+0x2E+4.
    //  * records are variable length names (\0 terminated) + 21 bytes:
    //    comp u32, align u32, dec u32, flags u8, offset u64.
    //    Confirmed by walking the whole table: 223620/308618/1218 records
    //    consume the table byte for byte, offsets are monotonic, and the
    //    resulting names/offsets/sizes match grf.dll's own reader.
    //  * header[0x26] is the exact record count for v3.
    //  * DES: if the payload does not start with 0x78 the table is single-DES
    //    (ECB, 8-byte blocks) encrypted with header key[0..7] and then zlib.
    //    None of the v3 GRFs on this machine use that path, so it is exercised
    //    only by the decoder probe, not by a real file.
    static List<EntryRef> ReadV3Entries(FileStream fs, byte[] hdr, string grfPath)
    {
        long tablePtr = (long)BitConverter.ToUInt64(hdr, 30);
        uint headerCount = BitConverter.ToUInt32(hdr, 38);
        long fileLen = fs.Length;
        var key = new byte[8];
        Buffer.BlockCopy(hdr, 16, key, 0, 8);

        string lastError = "no candidate offset";
        foreach (int prefix in new[] { 4, 0 })
        {
            long at = tablePtr + 46 + prefix;
            if (at < 46 || at + 8 > fileLen) continue;
            fs.Position = at;
            var sz = new byte[8];
            fs.ReadExactly(sz, 0, 8);
            uint compressed = BitConverter.ToUInt32(sz, 0);
            uint uncompressed = BitConverter.ToUInt32(sz, 4);
            if (compressed == 0 || compressed > 256 * 1024 * 1024 ||
                uncompressed == 0 || uncompressed > 512 * 1024 * 1024) { lastError = $"bad sizes {compressed}/{uncompressed} at {at}"; continue; }
            if (at + 8 + (long)compressed > fileLen) { lastError = $"table runs past EOF at {at}"; continue; }

            var cbuf = new byte[compressed];
            fs.ReadExactly(cbuf, 0, cbuf.Length);
            var table = DecodeTable(cbuf, uncompressed, key);
            if (table == null) { lastError = $"table at {at} is not zlib (plain or DES)"; continue; }

            var list = ParseV3Table(table, grfPath, fileLen, out int records, out string err);
            if (list == null) { lastError = err; continue; }
            if (records != headerCount)
            {
                Console.WriteLine($"WARN {grfPath}: decoded {records} v3 records, header says {headerCount}");
            }
            Console.WriteLine($"v3 table @0x{tablePtr:X} (+{prefix}): {records} records, {list.Count} files, zlib {uncompressed} bytes");

            // Container-level reality check: an unencrypted v3 file keeps a plain
            // zlib stream at ExactOffset. If the first unencrypted-looking entry
            // does not, this GRF's file contents use a content cipher we do not
            // implement (retro_data.grf does, data.grf only per-entry flags).
            try
            {
                var probe = list.FirstOrDefault(e => (e.Flags & 6) == 0);
                bool keyed = list.Any(e => Path.GetFileName(e.UnicodePath).Equals("__encryption.info", StringComparison.OrdinalIgnoreCase));
                if (probe != null && !keyed)
                {
                    fs.Position = probe.ExactOffset;
                    var b0 = new byte[1];
                    fs.ReadExactly(b0, 0, 1);
                    if (b0[0] != 0x78)
                        Console.WriteLine($"WARN {grfPath}: entry contents are ciphered ('{probe.UnicodePath}' does not start a zlib stream); only the file table is readable");
                }
            }
            catch { }
            return list;
        }
        throw new Exception($"cannot read GRF v3 file table in {grfPath}: {lastError}");
    }

    static byte[] DecodeTable(byte[] cbuf, uint uncompressed, byte[] key)
    {
        var payload = (byte[])cbuf.Clone();
        if (payload.Length > 0 && payload[0] != 0x78)
        {
            // Not zlib: the v3 table is DES (ECB, 8-byte blocks) then zlib.
            int n = payload.Length & ~7;
            if (n == 0) return null;
            Array.Resize(ref payload, n);
            Des.Decrypt(payload, key);
        }
        try
        {
            using var ms = new MemoryStream(payload);
            using var z = new ZLibStream(ms, CompressionMode.Decompress);
            using var output = new MemoryStream((int)uncompressed);
            z.CopyTo(output);
            if (output.Length != uncompressed) return null;
            return output.ToArray();
        }
        catch { return null; }
    }

    static List<EntryRef> ParseV3Table(byte[] table, string grfPath, long fileLen, out int records, out string error)
    {
        records = 0;
        error = null;
        var list = new List<EntryRef>();
        int pos = 0;
        while (pos < table.Length)
        {
            int nul = Array.IndexOf(table, (byte)0, pos);
            if (nul < 0 || nul + 22 > table.Length) { error = $"truncated record at {pos}"; return null; }
            var raw = new byte[nul - pos];
            if (raw.Length > 0) Buffer.BlockCopy(table, pos, raw, 0, raw.Length);
            uint sc = BitConverter.ToUInt32(table, nul + 1);
            uint sa = BitConverter.ToUInt32(table, nul + 5);
            uint sd = BitConverter.ToUInt32(table, nul + 9);
            byte flags = table[nul + 13];
            ulong offv = BitConverter.ToUInt64(table, nul + 14);
            pos = nul + 1 + 21;
            records++;

            if (raw.Length == 0) { error = $"empty name at record {records}"; return null; }
            if (offv > (ulong)fileLen || offv + 46 + sc > (ulong)fileLen) { error = $"record {records} '{SafeCp949(raw)}' ends past EOF"; return null; }

            if ((flags & 1) == 0) continue;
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
                ExactOffset = (long)offv + 46
            });
        }
        if (pos != table.Length) { error = $"table not fully consumed ({pos}/{table.Length})"; return null; }
        return list;
    }

    // Minimal single-DES, ECB, no external packages. Only block decryption is
    // needed (the v3 file table), and the GRF key is header key[0..7] in the
    // order it appears at 0x10 (01 02 03 04 05 06 07 08 for the files here).
    static class Des
    {
        static readonly int[] IP = { 58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7 };
        static readonly int[] FP = { 40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25 };
        static readonly int[] E = { 32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1 };
        static readonly int[] P = { 16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25 };
        static readonly int[] PC1 = { 57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4 };
        static readonly int[] PC2 = { 14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32 };
        static readonly int[] SHIFT = { 1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1 };
        static readonly int[,] S =
        {
            { 14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8, 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13 },
            { 15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5, 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9 },
            { 10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1, 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12 },
            { 7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9, 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14 },
            { 2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6, 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3 },
            { 12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8, 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13 },
            { 4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6, 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12 },
            { 13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2, 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11 }
        };

        static ulong Perm(ulong input, int[] table, int inBits)
        {
            ulong o = 0;
            foreach (int t in table) o = (o << 1) | ((input >> (inBits - t)) & 1UL);
            return o;
        }

        static ulong[] KeySchedule(byte[] key, bool decrypt)
        {
            ulong k = 0;
            for (int i = 0; i < 8; i++) k = (k << 8) | key[i];
            ulong kp = Perm(k, PC1, 64);
            uint c = (uint)((kp >> 28) & 0x0FFFFFFF), d = (uint)(kp & 0x0FFFFFFF);
            var sub = new ulong[16];
            for (int i = 0; i < 16; i++)
            {
                int s = SHIFT[i];
                c = ((c << s) | (c >> (28 - s))) & 0x0FFFFFFF;
                d = ((d << s) | (d >> (28 - s))) & 0x0FFFFFFF;
                sub[i] = Perm(((ulong)c << 28) | d, PC2, 56);
            }
            if (decrypt) Array.Reverse(sub);
            return sub;
        }

        static uint F(uint r, ulong subkey)
        {
            ulong er = Perm(r, E, 32) ^ subkey;
            uint o = 0;
            for (int i = 0; i < 8; i++)
            {
                int six = (int)((er >> (42 - 6 * i)) & 0x3F);
                int row = ((six >> 5) << 1) | (six & 1);
                int col = (six >> 1) & 0x0F;
                o = (o << 4) | (uint)S[i, row * 16 + col];
            }
            return (uint)Perm(o, P, 32);
        }

        public static ulong Crypt(ulong block, ulong[] sub)
        {
            ulong ip = Perm(block, IP, 64);
            uint l = (uint)(ip >> 32), r = (uint)ip;
            for (int i = 0; i < 16; i++)
            {
                uint t = l;
                l = r;
                r = t ^ F(r, sub[i]);
            }
            return Perm(((ulong)r << 32) | l, FP, 64);
        }

        public static ulong[] SubKeys(byte[] key, bool decrypt) => KeySchedule(key, decrypt);

        public static void Decrypt(byte[] data, byte[] key)
        {
            var sub = KeySchedule(key, true);
            for (int i = 0; i + 8 <= data.Length; i += 8)
            {
                ulong block = 0;
                for (int k = 0; k < 8; k++) block = (block << 8) | data[i + k];
                ulong o = Crypt(block, sub);
                for (int k = 7; k >= 0; k--) { data[i + k] = (byte)(o & 0xFF); o >>= 8; }
            }
        }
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

    // ---- GRF per-entry content cipher (flags 0x02 header / 0x04 data) ----
    //
    // This is Gravity's "DES" exactly as the RO client ships it. It is NOT
    // standard DES: `utilities.dll!DesDecryption.DesDecodeBlock` is a keyless
    // single-round Feistel network over each 8-byte block (IP, one round with
    // four fixed 64-entry S-boxes + 32-bit P permutation, FP). No key schedule,
    // no 16 rounds, no key - the GRF header key at 0x10 is only used for the
    // file table. Decoding is its own inverse for the tables involved, which is
    // why grf.dll uses the same block function for Encrypt and Decrypt.
    //
    // Block layout (DesDecryption._decodeFileData):
    //   * blocks 0..19 are always decoded
    //   * flags 0x02 (HeaderCrypted): every `cycle`-th block is decoded, the
    //     others get the periodic byte shuffle (every 7th non-decoded block)
    //   * flags 0x04 (DataCrypted): cycle is 0, i.e. only the first 20 blocks
    //   * `cycle` = digit count of SizeCompressed, remapped by
    //     cycle<3 ? 3 : cycle<5 ? cycle+1 : cycle>=7 ? cycle+15 : cycle+9
    //
    // data.grf stores its maps like this; without it a .rsw/.gat is served as
    // ciphertext ("can't find file" in the client).
    static class GravityDes
    {
        static readonly byte[] Ip =
        {
            58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,
            30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,
            59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,
            31,23,15,7
        };

        static readonly byte[] Fp =
        {
            40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,
            46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,
            44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,
            42,10,50,18,58,26,33,1,41,9,49,17,57,25
        };

        static readonly byte[] Tp =
        {
            16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
            2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
        };

        static readonly byte[][] S =
        {
            new byte[]
            {
                239,3,65,253,216,116,30,71,38,239,251,34,179,216,132,30,
                57,172,167,96,98,193,205,186,92,150,144,89,5,59,122,133,
                64,253,30,200,231,138,139,33,218,67,100,159,45,20,177,114,
                245,91,200,182,156,55,118,236,57,160,163,5,82,110,15,217
            },
            new byte[]
            {
                167,221,13,120,158,11,227,149,96,54,54,79,249,96,90,163,
                17,36,210,135,200,82,117,236,187,193,76,186,36,254,143,25,
                218,19,102,175,73,208,144,6,140,106,251,145,55,141,13,120,
                191,73,17,244,35,229,206,59,85,188,162,87,232,34,116,206
            },
            new byte[]
            {
                44,234,193,191,74,36,31,194,121,71,162,124,182,217,104,21,
                128,86,93,1,51,253,244,174,222,48,7,155,229,131,155,104,
                73,180,46,131,31,194,181,124,162,25,216,229,124,47,131,218,
                247,107,144,254,196,1,90,151,97,166,61,64,11,88,230,61
            },
            new byte[]
            {
                77,209,178,15,40,189,228,120,246,74,15,147,139,23,209,164,
                58,236,201,53,147,86,126,203,85,32,160,254,108,137,23,98,
                23,98,75,177,180,222,209,135,201,20,60,74,126,168,226,125,
                160,159,246,92,106,9,141,240,15,227,83,37,149,54,40,203
            }
        };

        static readonly byte[] Mask = { 128, 64, 32, 16, 8, 4, 2, 1 };

        static void Permute(byte[] src, byte[] table)
        {
            var tmp = new byte[8];
            for (int i = 0; i < table.Length; i++)
            {
                int b = table[i] - 1;
                if ((src[(b >> 3) & 7] & Mask[b & 7]) != 0)
                    tmp[(i >> 3) & 7] |= Mask[i & 7];
            }
            Buffer.BlockCopy(tmp, 0, src, 0, 8);
        }

        static void Round(byte[] src)
        {
            var six = new byte[8]
            {
                (byte)(((src[7] << 5) | (src[4] >> 3)) & 0x3F),
                (byte)(((src[4] << 1) | (src[5] >> 7)) & 0x3F),
                (byte)(((src[4] << 5) | (src[5] >> 3)) & 0x3F),
                (byte)(((src[5] << 1) | (src[6] >> 7)) & 0x3F),
                (byte)(((src[5] << 5) | (src[6] >> 3)) & 0x3F),
                (byte)(((src[6] << 1) | (src[7] >> 7)) & 0x3F),
                (byte)(((src[6] << 5) | (src[7] >> 3)) & 0x3F),
                (byte)(((src[7] << 1) | (src[4] >> 7)) & 0x3F)
            };
            for (int i = 0; i < S.Length; i++)
                six[i] = (byte)((S[i][six[i * 2]] & 0xF0) | (S[i][six[i * 2 + 1]] & 0x0F));

            six[4] = six[5] = six[6] = six[7] = 0;
            for (int j = 0; j < Tp.Length; j++)
            {
                int b = Tp[j] - 1;
                if ((six[b >> 3] & Mask[b & 7]) != 0)
                    six[(j >> 3) + 4] |= Mask[j & 7];
            }

            src[0] ^= six[4];
            src[1] ^= six[5];
            src[2] ^= six[6];
            src[3] ^= six[7];
        }

        public static void DecodeBlock(byte[] buf, int off)
        {
            var b = new byte[8];
            Buffer.BlockCopy(buf, off, b, 0, 8);
            Permute(b, Ip);
            Round(b);
            Permute(b, Fp);
            Buffer.BlockCopy(b, 0, buf, off, 8);
        }
    }
    static byte GrfSub(byte x)
    {
        switch (x)
        {
            case 0x00: return 0x2B;
            case 0x2B: return 0x00;
            case 0x6C: return 0x80;
            case 0x01: return 0x68;
            case 0x68: return 0x01;
            case 0x48: return 0x77;
            case 0x60: return 0xFF;
            case 0x77: return 0x48;
            case 0xB9: return 0xC0;
            case 0xC0: return 0xB9;
            case 0xFE: return 0xEB;
            case 0xEB: return 0xFE;
            case 0x80: return 0x6C;
            case 0xFF: return 0x60;
            default: return x;
        }
    }

    static void GrfDecryptBlock(byte[] buf, int off)
    {
        GravityDes.DecodeBlock(buf, off);
    }

    static void GrfShuffleBlock(byte[] buf, int o)
    {
        var s = new byte[8];
        Buffer.BlockCopy(buf, o, s, 0, 8);
        buf[o + 0] = s[3];
        buf[o + 1] = s[4];
        buf[o + 2] = s[6];
        buf[o + 3] = s[0];
        buf[o + 4] = s[1];
        buf[o + 5] = s[2];
        buf[o + 6] = s[5];
        buf[o + 7] = GrfSub(s[7]);
    }

    static void GrfDecode(byte[] buf, byte flags, int srclen, int length)
    {
        if ((flags & 0x06) == 0) return;
        if (length < 0 || length > buf.Length) length = buf.Length;

        // flags 0x04 (DataCrypted) => cycle 0, i.e. header-only decoding.
        // flags 0x02 (HeaderCrypted) => cycle = digit count of SizeCompressed.
        int cycle = 0;
        bool dataCrypted = (flags & 0x02) == 0;
        if (!dataCrypted)
        {
            cycle = 1;
            for (int t = 10; srclen >= t; t *= 10) cycle++;
        }
        cycle = cycle < 3 ? 3 : cycle < 5 ? cycle + 1 : cycle >= 7 ? cycle + 15 : cycle + 9;

        int num = 0;
        int block = 0;
        for (int o = 0; block * 8 < length; block++, o += 8)
        {
            if (block < 20 || (!dataCrypted && block % cycle == 0))
            {
                GrfDecryptBlock(buf, o);
            }
            else
            {
                if (num == 7 && !dataCrypted) { GrfShuffleBlock(buf, o); num = 0; }
                num++;
            }
        }
    }

    static readonly ConcurrentDictionary<string, byte[]> _grfKeys = new(StringComparer.OrdinalIgnoreCase);

    static byte[] GrfKey(string grfPath)
    {
        return _grfKeys.GetOrAdd(grfPath, p =>
        {
            var key = new byte[8];
            using var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            fs.Position = 0x10;
            fs.ReadExactly(key, 0, 8);
            return key;
        });
    }

    // A stored entry is plaintext when it already carries a zlib header; this is
    // the same discriminator grf.dll uses before deciding to decrypt.
    static bool LooksLikeZlib(byte[] b)
    {
        if (b.Length < 2 || b[0] != 0x78) return false;
        return b[1] == 0x01 || b[1] == 0x9C || b[1] == 0xDA || b[1] == 0x5E;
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
        int want = (int)e.Compressed;
        // Ciphered entries are stored padded to the 8-byte alignment recorded in
        // the table; decoding works on that padded length (grf.dll reads
        // SizeCompressedAlignment bytes and decrypts blocks over it). The GRF
        // Editor PRGA likewise xors every stored byte, padding included.
        if ((e.Flags & 0x06) != 0 || e.GrfEditor)
        {
            want = (int)e.Alignment;
            if (want < (int)e.Compressed) want = ((int)e.Compressed + 7) & ~7;
        }
        using (var fs = new FileStream(e.GrfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            fs.Position = e.ExactOffset;
            raw = new byte[want];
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
            // GRF Editor whole-file cipher (retro_data/retro_costume), then the
            // per-entry Gravity cipher (flags 0x02/0x04), then zlib.
            // Like grf.dll, an entry that already starts with a zlib header is
            // left alone: files added after the GRF was encrypted stay plaintext.
            if (e.GrfEditor && !LooksLikeZlib(raw))
            {
                if (GrfKeyBox == null) throw new Exception("GRF Editor key not loaded");
                GrfEditorPrga(GrfKeyBox, 0, GrfKeyBox.Length, raw, (int)e.Decompressed);
            }
            else if ((e.Flags & 0x06) != 0)
            {
                GrfDecode(raw, e.Flags, (int)e.Compressed, raw.Length);
            }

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
        if (Index.ContainsKey(p)) return p;

        // roBrowser sends Korean GRF paths as the UTF-8 encoding of their
        // Latin-1 representation ("ÀÎ°£Á·" instead of "인간족"), so the plain
        // lookup misses and every such sprite 404s (missing bodies -> the
        // classic floating head). Rebuild the original bytes and decode them
        // as CP949, which is what the GRF names use.
        if (p.Any(c => c > 0xFF)) return null;
        var bytes = new byte[p.Length];
        for (int i = 0; i < p.Length; i++) bytes[i] = (byte)p[i];
        var cp949 = SafeCp949(bytes);
        if (!string.IsNullOrEmpty(cp949) && Index.ContainsKey(cp949)) return cp949;
        return null;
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
                    var re = new Regex(filter, RegexOptions.IgnoreCase);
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
                  ?? Entries.FirstOrDefault(e => e.ClientPath.Contains(contains, StringComparison.OrdinalIgnoreCase));
        if (hit == null)
        {
            Console.WriteLine($"no entry matching '{contains}' in {grfPath} ({Entries.Count} entries)");
            return;
        }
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
        foreach (var e in Entries)
        {
            if (!written.Add(e.UnicodePath)) continue;
            try
            {
                var rel = e.UnicodePath.Replace('/', '\\').TrimStart('\\');
                var dest = Path.Combine(outDir, rel);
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

    // Writes the entry bytes exactly as stored, before the content cipher and
    // before zlib: handy when characterising the cipher.
    static void DumpRaw(string grfPath, string contains, string outPath)
    {
        Load(new[] { grfPath }, null);
        var hit = Entries.FirstOrDefault(e => e.UnicodePath.Contains(contains, StringComparison.OrdinalIgnoreCase))
                  ?? Entries.FirstOrDefault(e => e.ClientPath.Contains(contains, StringComparison.OrdinalIgnoreCase));
        if (hit == null) { Console.WriteLine($"no entry matching '{contains}'"); return; }
        var raw = ReadRawEntry(hit);
        File.WriteAllBytes(outPath, raw);
        Console.WriteLine($"{hit.UnicodePath} flags={hit.Flags} comp={hit.Compressed} align={hit.Alignment} dec={hit.Decompressed} raw={raw.Length} head={BitConverter.ToString(raw.Take(8).ToArray())}");
    }

    // Samples entries whose contents are ciphered by flags and checks the
    // decoded bytes: exact declared size and the magic expected for the
    // extension. This is the regression test for the Gravity content cipher.
    static void VerifyCrypt(string grfPath, int limit)
    {
        Load(new[] { grfPath }, null);
        var sample = Entries.Where(x => (x.Flags & 0x06) != 0).Take(limit).ToList();
        int ok = 0, bad = 0, magicOk = 0, magicN = 0;
        foreach (var e in sample)
        {
            try
            {
                var d = GetData(e);
                if (d.Length != e.Decompressed) { bad++; Console.WriteLine($"BAD {e.UnicodePath}: {d.Length} != {e.Decompressed}"); continue; }
                ok++;
                var want = MagicFor(e.UnicodePath);
                if (want != null)
                {
                    magicN++;
                    if (d.Length >= want.Length && want.SequenceEqual(d.Take(want.Length))) magicOk++;
                    else Console.WriteLine($"BADMAGIC {e.UnicodePath}: {BitConverter.ToString(d.Take(8).ToArray())} expected {Encoding.ASCII.GetString(want)}");
                }
            }
            catch (Exception ex) { bad++; Console.WriteLine($"ERR {e.UnicodePath}: {ex.Message}"); }
        }
        Console.WriteLine($"verifycrypt {grfPath}: ok={ok} bad={bad} magic_ok={magicOk}/{magicN} sampled={sample.Count}");
    }

    static byte[] MagicFor(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        return ext switch
        {
            ".rsw" => Encoding.ASCII.GetBytes("GRSW"),
            ".gat" => Encoding.ASCII.GetBytes("GRAT"),
            ".gnd" => Encoding.ASCII.GetBytes("GRGN"),
            ".gif" => Encoding.ASCII.GetBytes("GIF8"),
            ".bmp" => Encoding.ASCII.GetBytes("BM"),
            ".png" => new byte[] { 0x89, 0x50, 0x4E, 0x47 },
            _ => null
        };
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

    // ---------- GRF Editor "full file" encryption key hunt ----------
    // retro_data.grf / retro_costume.grf are encrypted with GRF Editor's keyed
    // PRGA: an arbitrary-length byte array used directly as an RC4-like S-box,
    // keystream starting at SizeDecompressed, XORed over the stored bytes. The
    // GRF only carries CRC32(key) (`__encryption.info` / `enc.info`), so the key
    // has to be found in the client binaries. This scans every window of the
    // binary as a candidate key and keeps the ones that turn a known entry into
    // zlib that inflates to the declared size.
    static byte[] ReadRawEntry(EntryRef e)
    {
        int want = Math.Max((int)e.Compressed, (int)e.Alignment);
        var raw = new byte[want];
        using var fs = new FileStream(e.GrfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        fs.Position = e.ExactOffset;
        int read = 0;
        while (read < raw.Length) { int n = fs.Read(raw, read, raw.Length - read); if (n == 0) break; read += n; }
        Array.Resize(ref raw, read);
        return raw;
    }

    static void GrfEditorPrga(byte[] key, int keyOff, int keyLen, byte[] data, int dec)
    {
        // work on a copy: the PRGA permutes the S-box, so the caller's key must
        // stay pristine (this runs once per entry)
        var s = new byte[keyLen];
        Buffer.BlockCopy(key, keyOff, s, 0, keyLen);
        int num = dec % keyLen;
        int j = 0;
        for (int i = 0; i < data.Length; i++)
        {
            num = (num + 1) % keyLen;
            j = (j + s[num]) % keyLen;
            byte t = s[num]; s[num] = s[j]; s[j] = t;
            data[i] ^= s[(s[num] + s[j]) % keyLen];
        }
    }

    static void KeyHunt(string binPath, string grfPath, string needle, string outKeyPath)
    {
        Load(new[] { grfPath }, null);
        var e = Entries.FirstOrDefault(x => x.UnicodePath.Contains(needle, StringComparison.OrdinalIgnoreCase));
        if (e == null) { Console.WriteLine("no entry matching " + needle); return; }
        var cipher = ReadRawEntry(e);
        var bin = File.ReadAllBytes(binPath);
        Console.WriteLine($"entry {e.UnicodePath} comp={e.Compressed} align={e.Alignment} dec={e.Decompressed} head={BitConverter.ToString(cipher.Take(8).ToArray())}");
        Console.WriteLine($"scan {binPath} ({bin.Length} bytes)");

        byte[] zlib2 = { 0x01, 0x9C, 0xDA, 0x5E };
        int found = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        foreach (int keyLen in new[] { 256, 260, 264, 128, 512 })
        {
            if (keyLen > bin.Length) continue;
            var kb = new byte[keyLen];
            for (int off = 0; off + keyLen <= bin.Length; off++)
            {
                Buffer.BlockCopy(bin, off, kb, 0, keyLen);

                // two keystream bytes are enough to filter the 15 MB of windows
                int num = (int)e.Decompressed, j = 0;
                num = (num + 1) % keyLen;
                j = (j + kb[num]) % keyLen;
                Swap(kb, num, j);
                byte k0 = kb[(kb[num] + kb[j]) % keyLen];
                num = (num + 1) % keyLen;
                j = (j + kb[num]) % keyLen;
                Swap(kb, num, j);
                byte k1 = kb[(kb[num] + kb[j]) % keyLen];

                if ((byte)(cipher[0] ^ k0) != 0x78) continue;
                if (Array.IndexOf(zlib2, (byte)(cipher[1] ^ k1)) < 0) continue;

                var buf = (byte[])cipher.Clone();
                GrfEditorPrga(bin, off, keyLen, buf, (int)e.Decompressed);
                try
                {
                    var d = Inflate(buf, (int)e.Decompressed);
                    if (d.Length != e.Decompressed) continue;
                    found++;
                    var key = new byte[keyLen];
                    Buffer.BlockCopy(bin, off, key, 0, keyLen);
                    Console.WriteLine($"HIT off=0x{off:X} len={keyLen} crc={Crc32(key):X8} dec={d.Length} head={BitConverter.ToString(d.Take(8).ToArray())}");
                    var kp = outKeyPath ?? Path.Combine(Path.GetTempPath(), $"grfkey_{keyLen}_{off:X}.bin");
                    File.WriteAllBytes(kp, key);
                    Console.WriteLine("key -> " + kp);
                    if (found >= 3) return;
                }
                catch { }
            }
            Console.WriteLine($"keylen {keyLen}: scanned, hits={found}, {sw.Elapsed.TotalSeconds:F1}s");
        }
        Console.WriteLine($"done, hits={found}, {sw.Elapsed.TotalSeconds:F1}s");
    }

    static void Swap(byte[] a, int x, int y) { byte t = a[x]; a[x] = a[y]; a[y] = t; }

    // GRF Editor keys are S-box permutations, so a valid key window can be found
    // even when the blob is not used verbatim. Two shapes are checked:
    //   256 bytes            -> S-box used directly by the PRGA
    //   260 bytes seed+box    -> box[i] ^= ((seed * m)^i) is the permutation
    //                           (m = 17 for decrypt, 47 for the encoder)
    // Every candidate is tested by decrypting a known entry and inflating it.
    static void KeyHuntPerm(string binPath, string grfPath, string needle, string outKeyPath)
    {
        Load(new[] { grfPath }, null);
        var e = Entries.FirstOrDefault(x => x.UnicodePath.Contains(needle, StringComparison.OrdinalIgnoreCase));
        if (e == null) { Console.WriteLine("no entry matching " + needle); return; }
        var cipher = ReadRawEntry(e);
        var bin = File.ReadAllBytes(binPath);
        Console.WriteLine($"entry {e.UnicodePath} comp={e.Compressed} align={e.Alignment} dec={e.Decompressed} head={BitConverter.ToString(cipher.Take(8).ToArray())}");
        Console.WriteLine($"scan {binPath} ({bin.Length} bytes) for permutation key windows");

        var seen = new bool[256];
        var box = new byte[256];
        int cands = 0, hits = 0;

        bool IsPerm(byte[] b, int off)
        {
            Array.Clear(seen);
            for (int i = 0; i < 256; i++)
            {
                byte v = b[off + i];
                if (seen[v]) return false;
                seen[v] = true;
            }
            return true;
        }

        void TryKey(string kind, int off, byte[] key, int[] poses)
        {
            cands++;
            Console.WriteLine($"  candidate {kind} off=0x{off:X} len={key.Length} crc={Crc32(key):X8} head={BitConverter.ToString(key.Take(8).ToArray())}");
            for (int p = 0; p < 256; p++)
            {
                var k = (byte[])key.Clone();
                int num = p, j = 0;
                num = (num + 1) % k.Length;
                j = (j + k[num]) % k.Length;
                Swap(k, num, j);
                byte k0 = k[(k[num] + k[j]) % k.Length];
                num = (num + 1) % k.Length;
                j = (j + k[num]) % k.Length;
                Swap(k, num, j);
                byte k1 = k[(k[num] + k[j]) % k.Length];
                if ((byte)(cipher[0] ^ k0) != 0x78) continue;
                if ((byte)(cipher[1] ^ k1) != 0x78 && (byte)(cipher[1] ^ k1) != 0x01 &&
                    (byte)(cipher[1] ^ k1) != 0x9C && (byte)(cipher[1] ^ k1) != 0xDA &&
                    (byte)(cipher[1] ^ k1) != 0x5E) continue;

                var buf = (byte[])cipher.Clone();
                GrfEditorPrga(key, 0, key.Length, buf, p);
                try
                {
                    var d = Inflate(buf, (int)e.Decompressed);
                    if (d.Length != e.Decompressed) continue;
                    hits++;
                    Console.WriteLine($"HIT {kind} off=0x{off:X} len={key.Length} pos={p} crc={Crc32(key):X8} head={BitConverter.ToString(d.Take(8).ToArray())}");
                    var kp = outKeyPath ?? Path.Combine(Path.GetTempPath(), $"grfkey_{off:X}.bin");
                    File.WriteAllBytes(kp, key);
                    Console.WriteLine("key -> " + kp);
                }
                catch { }
            }
        }

        var poses = new[] { (int)e.Decompressed, 0 };
        for (int off = 0; off + 256 <= bin.Length; off++)
        {
            if (IsPerm(bin, off)) TryKey("direct", off, bin.AsSpan(off, 256).ToArray(), poses);
        }
        Console.WriteLine($"pass1 direct-256 candidates={cands} hits={hits}");

        foreach (int mul in new[] { 17, 47 })
        {
            for (int off = 0; off + 260 <= bin.Length; off++)
            {
                int seed = BitConverter.ToInt32(bin, off);
                int n = seed;
                for (int i = 0; i < 256; i++)
                {
                    box[i] = (byte)(bin[off + 4 + i] ^ (n & 0xFF));
                    n = unchecked(n * mul);
                }
                Array.Clear(seen);
                bool ok = true;
                for (int i = 0; i < 256; i++) { if (seen[box[i]]) { ok = false; break; } seen[box[i]] = true; }
                if (ok) TryKey($"seed{mul}", off, (byte[])box.Clone(), poses);
            }
            Console.WriteLine($"pass2 seed*{mul} candidates={cands} hits={hits}");
        }
        Console.WriteLine($"done candidates={cands} hits={hits}");
    }

    static uint Crc32(byte[] data)
    {
        uint crc = 0xFFFFFFFF;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int k = 0; k < 8; k++) crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
        }
        return ~crc;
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
