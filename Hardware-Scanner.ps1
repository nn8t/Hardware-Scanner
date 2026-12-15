#Requires -Version 5.1
<#
    nn8t // HARDWARE SCANNER  -  deep, READ-ONLY hardware / firmware / live-readings report
    Copyright (c) 2026 nn8t. All rights reserved.
    Use is subject to the terms in the LICENSE file.

    Nothing on the system is changed. Run "Start-Hardware-Scanner.bat" (asks for admin so it can read
    disk health, TPM and firmware details).

    Switches:
      -ReportOnly   no animation / menu, just scan and write the report file
      -OutDir path  where to save the report (default: this script's folder)
      -Deep part    deep scan of one part: cpu ram gpu monitor disk board net usb any
      -DeepPick n   which item to take when the part has several (default 1)
      -DeepSearch s search text for -Deep any
#>
param([switch]$ReportOnly, [string]$OutDir, [string]$Deep, [int]$DeepPick = 1, [string]$DeepSearch)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$Interactive = -not $ReportOnly

$IsAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and $Interactive) {
    try {
        Start-Process powershell.exe -Verb RunAs -ErrorAction Stop -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        exit
    } catch { }   # UAC declined -> continue with limited info
}
if (-not $OutDir) { $OutDir = $PSScriptRoot }

# ================================================================== NATIVE HELPERS
try {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
namespace NN8T {
    public static class Sys {
        [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int h);
        [DllImport("kernel32.dll")] static extern bool GetConsoleMode(IntPtr h, out uint m);
        [DllImport("kernel32.dll")] static extern bool SetConsoleMode(IntPtr h, uint m);
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct FONTINFO {
            public uint cbSize; public uint nFont; public short X; public short Y;
            public int FontFamily; public int FontWeight;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string FaceName;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool SetCurrentConsoleFontEx(IntPtr h, bool max, ref FONTINFO f);
        [DllImport("kernel32.dll")] static extern bool GetSystemCpuSetInformation(IntPtr info, uint len, out uint ret, IntPtr proc, uint flags);
        [DllImport("kernel32.dll")] public static extern bool IsProcessorFeaturePresent(uint feature);
        [DllImport("kernel32.dll")] static extern bool GetFirmwareType(out int t);
        [DllImport("ntdll.dll")] static extern int NtQueryTimerResolution(out uint min, out uint max, out uint cur);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DEVMODE {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
            public short dmSpecVersion; public short dmDriverVersion; public short dmSize; public short dmDriverExtra; public int dmFields;
            public int dmPositionX; public int dmPositionY; public int dmDisplayOrientation; public int dmDisplayFixedOutput;
            public short dmColor; public short dmDuplex; public short dmYResolution; public short dmTTOption; public short dmCollate;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
            public short dmLogPixels; public int dmBitsPerPel; public int dmPelsWidth; public int dmPelsHeight;
            public int dmDisplayFlags; public int dmDisplayFrequency;
            public int dmICMMethod; public int dmICMIntent; public int dmMediaType; public int dmDitherType;
            public int dmReserved1; public int dmReserved2; public int dmPanningWidth; public int dmPanningHeight;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DISPLAY_DEVICE {
            public int cb;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]  public string DeviceName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceString;
            public int StateFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceID;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceKey;
        }
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplayDevices(string dev, uint i, ref DISPLAY_DEVICE dd, uint flags);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplaySettings(string dev, int mode, ref DEVMODE dm);

        // ---- firmware tables (SMBIOS 'RSMB', ACPI 'ACPI')
        [DllImport("kernel32.dll")] static extern uint GetSystemFirmwareTable(uint provider, uint id, byte[] buf, uint size);
        [DllImport("kernel32.dll")] static extern uint EnumSystemFirmwareTables(uint provider, byte[] buf, uint size);
        static uint Sig(string s) { return (uint)((s[0] << 24) | (s[1] << 16) | (s[2] << 8) | s[3]); }
        public static byte[] FirmwareTable(string provider, uint id) {
            uint p = Sig(provider); uint n = GetSystemFirmwareTable(p, id, null, 0);
            if (n == 0) return new byte[0];
            byte[] b = new byte[n]; GetSystemFirmwareTable(p, id, b, n); return b;
        }
        public static uint[] FirmwareTableIds(string provider) {
            uint p = Sig(provider); uint n = EnumSystemFirmwareTables(p, null, 0);
            if (n == 0) return new uint[0];
            byte[] b = new byte[n]; EnumSystemFirmwareTables(p, b, n);
            uint[] r = new uint[n / 4]; for (int i = 0; i < r.Length; i++) r[i] = BitConverter.ToUInt32(b, i * 4); return r;
        }

        // ---- logical processor relationships (caches etc.)
        [DllImport("kernel32.dll")] static extern bool GetLogicalProcessorInformationEx(int rel, IntPtr buf, ref uint len);
        public static byte[] LpInfo(int rel) {
            uint len = 0; GetLogicalProcessorInformationEx(rel, IntPtr.Zero, ref len);
            if (len == 0) return new byte[0];
            IntPtr b = Marshal.AllocHGlobal((int)len);
            try { if (!GetLogicalProcessorInformationEx(rel, b, ref len)) return new byte[0]; byte[] r = new byte[len]; Marshal.Copy(b, r, 0, (int)len); return r; }
            finally { Marshal.FreeHGlobal(b); }
        }

        // ---- raw device I/O (read-only queries)
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int ret, IntPtr ov);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        static void Put(byte[] b, int o, int v) { BitConverter.GetBytes(v).CopyTo(b, o); }
        static byte[] Ioctl(string path, uint access, uint share, uint code, byte[] inBuf, int outSize) {
            IntPtr h = CreateFile(path, access, share, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h.ToInt64() == -1) return null;
            try {
                byte[] o = new byte[outSize]; int ret;
                if (!DeviceIoControl(h, code, inBuf, inBuf.Length, o, outSize, out ret, IntPtr.Zero)) return null;
                byte[] r = new byte[ret]; Array.Copy(o, r, ret); return r;
            } finally { CloseHandle(h); }
        }
        // IOCTL_STORAGE_QUERY_PROPERTY, standard query of one property id
        public static byte[] StorageQuery(int disk, int propertyId) {
            byte[] q = new byte[12]; Put(q, 0, propertyId); Put(q, 4, 0);
            return Ioctl(@"\\.\PhysicalDrive" + disk, 0, 3, 0x2D1400, q, 1024);
        }
        // NVMe protocol-specific query (identify / log page). Read-only; needs admin.
        public static byte[] NvmeQuery(int disk, int propertyId, int dataType, int reqValue, int reqSub, int len) {
            int total = 8 + 40 + len;
            byte[] b = new byte[total];
            Put(b, 0, propertyId); Put(b, 4, 0);
            Put(b, 8, 3); Put(b, 12, dataType); Put(b, 16, reqValue); Put(b, 20, reqSub); Put(b, 24, 40); Put(b, 28, len);
            byte[] o = Ioctl(@"\\.\PhysicalDrive" + disk, 0xC0000000, 3, 0x2D1400, b, total);
            if (o == null || o.Length < 48) return null;
            int off = BitConverter.ToInt32(o, 24); int dl = BitConverter.ToInt32(o, 28);
            if (off == 0 || dl == 0 || 8 + off >= o.Length) return null;
            int n = Math.Min(dl, o.Length - 8 - off);
            byte[] d = new byte[n]; Array.Copy(o, 8 + off, d, 0, n); return d;
        }

        // ---- USB hub queries
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Get_Device_Interface_List_Size(out uint len, ref Guid g, string devId, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Get_Device_Interface_List(ref Guid g, string devId, char[] buf, uint len, uint flags);
        public static string InterfacePath(string guid, string devId) {
            Guid g = new Guid(guid); uint n;
            if (CM_Get_Device_Interface_List_Size(out n, ref g, devId, 0) != 0 || n <= 1) return null;
            char[] buf = new char[n];
            if (CM_Get_Device_Interface_List(ref g, devId, buf, n, 0) != 0) return null;
            string s = new string(buf); int z = s.IndexOf('\0'); return z > 0 ? s.Substring(0, z) : null;
        }
        public static byte[] HubIoctl(string hubPath, uint code, byte[] inBuf, int outSize) {
            return Ioctl(hubPath, 0x40000000, 2, code, inBuf, outSize);
        }

        public static void EnableVT() { IntPtr h = GetStdHandle(-11); uint m; if (GetConsoleMode(h, out m)) SetConsoleMode(h, m | 4); }
        public static void SetFont(string face, short size) {
            FONTINFO f = new FONTINFO(); f.cbSize = (uint)Marshal.SizeOf(f); f.FaceName = face; f.Y = size; f.FontFamily = 54; f.FontWeight = 400;
            SetCurrentConsoleFontEx(GetStdHandle(-11), false, ref f);
        }
        public static byte[] CpuSets() {
            uint len = 0; GetSystemCpuSetInformation(IntPtr.Zero, 0, out len, IntPtr.Zero, 0);
            if (len == 0) return new byte[0];
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try {
                if (!GetSystemCpuSetInformation(buf, len, out len, IntPtr.Zero, 0)) return new byte[0];
                byte[] b = new byte[len]; Marshal.Copy(buf, b, 0, (int)len); return b;
            } finally { Marshal.FreeHGlobal(buf); }
        }
        public static int FirmwareType() { int t = 0; try { GetFirmwareType(out t); } catch { } return t; }
        public static uint[] TimerRes() { uint a, b, c; NtQueryTimerResolution(out a, out b, out c); return new uint[] { a, b, c }; }
        public static string[] Displays() {
            List<string> list = new List<string>();
            for (uint i = 0; ; i++) {
                DISPLAY_DEVICE dd = new DISPLAY_DEVICE(); dd.cb = Marshal.SizeOf(dd);
                if (!EnumDisplayDevices(null, i, ref dd, 0)) break;
                if ((dd.StateFlags & 1) == 0) continue;
                DEVMODE cur = new DEVMODE(); cur.dmSize = (short)Marshal.SizeOf(cur);
                if (!EnumDisplaySettings(dd.DeviceName, -1, ref cur)) continue;
                int maxHz = 0, maxW = 0, maxH = 0;
                for (int m = 0; ; m++) {
                    DEVMODE dm = new DEVMODE(); dm.dmSize = (short)Marshal.SizeOf(dm);
                    if (!EnumDisplaySettings(dd.DeviceName, m, ref dm)) break;
                    if (dm.dmPelsWidth == cur.dmPelsWidth && dm.dmPelsHeight == cur.dmPelsHeight && dm.dmDisplayFrequency > maxHz) maxHz = dm.dmDisplayFrequency;
                    if ((long)dm.dmPelsWidth * dm.dmPelsHeight > (long)maxW * maxH) { maxW = dm.dmPelsWidth; maxH = dm.dmPelsHeight; }
                }
                list.Add(string.Join("|", new string[] { dd.DeviceName, dd.DeviceString, cur.dmPelsWidth.ToString(), cur.dmPelsHeight.ToString(),
                    cur.dmDisplayFrequency.ToString(), cur.dmBitsPerPel.ToString(), maxHz.ToString(), maxW.ToString(), maxH.ToString(),
                    ((dd.StateFlags & 4) != 0) ? "primary" : "" }));
            }
            return list.ToArray();
        }
    }
}
'@
    $Native = $true
} catch { $Native = $false }

# ================================================================== THEME
$E    = [char]27
$R    = "$E[0m"
$Rand = New-Object Random
$W = 120; $H = 40
if ($Interactive) {
    try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
    try { $Host.UI.RawUI.WindowTitle = 'nn8t  //  HARDWARE SCANNER' } catch {}
    if ($Native) { try { [NN8T.Sys]::EnableVT(); if (-not $env:WT_SESSION) { [NN8T.Sys]::SetFont('Consolas', 16) } } catch {} }
    $W = [Math]::Max(80, [Console]::WindowWidth)
    $H = [Math]::Max(25, [Console]::WindowHeight)
}

function Rgb([int]$r, [int]$g, [int]$b) { "$E[38;2;$r;$g;${b}m" }
$Stops = @(@(0, 229, 255), @(140, 80, 255), @(255, 0, 170))
function Get-Grad([double]$t) {
    if ($t -lt 0) { $t = 0 }; if ($t -gt 1) { $t = 1 }
    $seg = [Math]::Min([int][Math]::Floor($t * 2), 1); $lt = $t * 2 - $seg
    $a = $Stops[$seg]; $z = $Stops[$seg + 1]
    Rgb ([int]($a[0] + ($z[0] - $a[0]) * $lt)) ([int]($a[1] + ($z[1] - $a[1]) * $lt)) ([int]($a[2] + ($z[2] - $a[2]) * $lt))
}
$C_Dim = Rgb 90 100 130; $C_Soft = Rgb 150 160 190; $C_Text = Rgb 215 225 240; $C_White = "$E[97m"
$C_Cyan = Rgb 0 229 255; $C_Pink = Rgb 255 0 170; $C_Vio = Rgb 140 80 255
$C_Ok = Rgb 0 255 140; $C_Warn = Rgb 255 190 0; $C_Bad = Rgb 255 70 110
$StateColor = @{ ok = $C_Ok; warn = $C_Warn; caution = $C_Warn; bad = $C_Bad; dim = $C_Dim; '' = $C_Text }

$G_BLK = [char]0x2588; $G_SHD = [char]0x2591; $G_HL = [char]0x2500; $G_ARR = [char]0x25B8
$G_DOT = [char]0x25CF; $G_BAR = [char]0x258C; $DEG = [char]0x00B0

# load bars: green -> yellow -> red
$LoadCols = for ($i = 0; $i -lt 24; $i++) {
    $t = $i / 23
    if ($t -lt 0.5) { Rgb ([int](510 * $t)) 255 ([int](140 - 280 * $t)) } else { Rgb 255 ([int](255 - 390 * ($t - 0.5))) ([int](180 * ($t - 0.5))) }
}

$ArtRaw = @(
    '###]   ##]###]   ##] #####] ########]',
    '####]  ##|####]  ##|##[==##]{==##[==}',
    '##[##] ##|##[##] ##|{#####[}   ##|   ',
    '##|{##]##|##|{##]##|##[==##]   ##|   ',
    '##| {####|##| {####|{#####[}   ##|   ',
    '{=}  {===}{=}  {===} {====}    {=}   '
)
$Map = @{ '#' = 0x2588; '=' = 0x2550; '[' = 0x2554; ']' = 0x2557; '{' = 0x255A; '}' = 0x255D; '|' = 0x2551 }
$Art = foreach ($l in $ArtRaw) { -join ($l.ToCharArray() | ForEach-Object { if ($Map.ContainsKey([string]$_)) { [char]$Map[[string]$_] } else { $_ } }) }
$LogoW = $ArtRaw[0].Length
$LogoLeft = [Math]::Max(0, [int](($W - $LogoW) / 2))
$LogoColors = for ($x = 0; $x -lt $LogoW; $x++) { Get-Grad ($x / ($LogoW - 1)) }
$Noise = '#$%&@*!?<>/\|=+~^01'
$GlitchCols = @((Rgb 255 40 90), (Rgb 0 255 230), (Rgb 255 255 255))
$Margin = '  '
$KeyW = 32

function Get-Pad([int]$len) { ' ' * [Math]::Max(0, [int](($W - $len) / 2)) }


function Write-Logo([int]$Top, [int]$Hi = -100, [double]$Glitch = 0) {
    $sb = New-Object Text.StringBuilder
    for ($y = 0; $y -lt $Art.Count; $y++) {
        $shift = 0; if ($Glitch -gt 0 -and $Rand.NextDouble() -lt $Glitch) { $shift = $Rand.Next(-3, 4) }
        [void]$sb.Append("$E[$($Top + $y + 1);1H$E[2K$E[$($Top + $y + 1);$([Math]::Max(1, $LogoLeft + 1 + $shift))H")
        $line = $Art[$y]
        for ($x = 0; $x -lt $line.Length; $x++) {
            $ch = $line[$x]
            if ($ch -eq ' ') { [void]$sb.Append(' '); continue }
            if ($Glitch -gt 0 -and $Rand.NextDouble() -lt $Glitch) { [void]$sb.Append($GlitchCols[$Rand.Next(3)]).Append($Noise[$Rand.Next($Noise.Length)]) }
            elseif ([Math]::Abs($x - $Hi) -le 1) { [void]$sb.Append($C_White).Append($ch) }
            else { [void]$sb.Append($LogoColors[$x]).Append($ch) }
        }
    }
    [void]$sb.Append($R); [Console]::Write($sb.ToString())
}

function Write-Type([string]$Text, [string]$Color = '', [int]$Delay = 8, [int]$Chunk = 1) {
    [Console]::Write($Color)
    for ($i = 0; $i -lt $Text.Length; $i += $Chunk) { [Console]::Write($Text.Substring($i, [Math]::Min($Chunk, $Text.Length - $i))); Start-Sleep -Milliseconds $Delay }
    [Console]::Write($R)
}

function Write-GradLine([int]$Len, [switch]$Animate) {
    [Console]::Write((Get-Pad $Len))
    for ($i = 0; $i -lt $Len; $i++) { [Console]::Write((Get-Grad ($i / ($Len - 1))) + $G_HL); if ($Animate -and ($i % 3 -eq 0)) { Start-Sleep -Milliseconds 5 } }
    [Console]::WriteLine($R)
}

function Get-BarStr([double]$Pct, [int]$Width = 24, [switch]$Plain) {
    if ($Pct -lt 0) { $Pct = 0 }; if ($Pct -gt 100) { $Pct = 100 }
    $fill = [int][Math]::Round($Pct / 100 * $Width)
    if ($Plain) { return '[' + ('#' * $fill) + ('-' * ($Width - $fill)) + ']' }
    $sb = New-Object Text.StringBuilder
    for ($i = 0; $i -lt $Width; $i++) {
        if ($i -lt $fill) { [void]$sb.Append($LoadCols[[int]($i * 23 / [Math]::Max(1, $Width - 1))]).Append($G_BLK) }
        else { [void]$sb.Append($C_Dim).Append($G_SHD) }
    }
    [void]$sb.Append($R); $sb.ToString()
}

# ================================================================== REPORT MODEL
$Report = New-Object System.Collections.ArrayList
function Sec([string]$t)  { [void]$Report.Add(@{ T = 'sec'; V = $t }) }
function Sub([string]$t)  { [void]$Report.Add(@{ T = 'sub'; V = $t }) }
function Note([string]$t, [string]$s = 'dim') { [void]$Report.Add(@{ T = 'note'; V = $t; S = $s }) }
function Bar([string]$k, [double]$p, [string]$v) { [void]$Report.Add(@{ T = 'bar'; K = $k; P = $p; V = $v }) }
function KV([string]$k, $v, [string]$s = '', [int]$kw = 0) {
    if ($v -is [array]) { $v = ($v | Where-Object { $_ -ne $null -and "$_" -ne '' }) -join ', ' }
    $v = "$v".Trim()
    if ($v -eq '') { $v = 'n/a'; if (-not $s) { $s = 'dim' } }
    if (-not $kw) { $kw = [Math]::Min(46, [Math]::Max($KeyW, $k.Length + 2)) }   # widen for long names
    [void]$Report.Add(@{ T = 'kv'; K = $k; V = $v; S = $s; KW = $kw })
}
function KVo([string]$k, $v, [string]$s = '') {   # only adds the row when there is a real value
    $t = "$v".Trim(' ', '/')
    if ($t -and $t -ne 'n/a') { KV $k $v $s }
}

function Write-Item($it) {
    switch ($it.T) {
        'sec' {
            [Console]::WriteLine()
            $title = " $($it.V) "
            $line = [string]$G_HL * [Math]::Max(4, [Math]::Min(96, $W - 6) - $title.Length - 3)
            [Console]::WriteLine("$Margin$C_Pink$G_BAR$C_Cyan$G_HL$G_HL$C_White$title$(Get-Grad 0.5)$line$R")
        }
        'sub'  { [Console]::WriteLine("$Margin  $C_Vio$G_ARR $C_Cyan$($it.V)$R") }
        'note' { [Console]::WriteLine("$Margin    $($StateColor[$it.S])$G_DOT $($it.V)$R") }
        'bar'  { [Console]::WriteLine(("$Margin    $C_Soft{0,-14}$R " -f $it.K) + (Get-BarStr $it.P 28) + " $C_Text$($it.V)$R") }
        'kv'   {
            $kw = $it.KW; if (-not $kw) { $kw = $KeyW }
            $k = $it.K; if ($k.Length -gt $kw - 2) { $k = $k.Substring(0, $kw - 3) + '~' }
            $k = ($k + ' ').PadRight($kw, '.')
            $v = $it.V; $max = $W - $Margin.Length - 4 - $kw - 2
            if ($v.Length -gt $max) { $v = $v.Substring(0, [Math]::Max(10, $max - 1)) + '~' }
            [Console]::WriteLine("$Margin    $C_Dim$k $($StateColor[$it.S])$v$R")
        }
    }
}

function Get-PlainReport([int]$From = 0) {
    $out = New-Object System.Collections.Generic.List[string]
    for ($ix = $From; $ix -lt $Report.Count; $ix++) {
        $it = $Report[$ix]
        switch ($it.T) {
            'sec'  { $out.Add(''); $out.Add('=' * 78); $out.Add("  $($it.V)"); $out.Add('=' * 78) }
            'sub'  { $out.Add(''); $out.Add("  -- $($it.V) --") }
            'note' { $out.Add("    * $($it.V)") }
            'bar'  { $out.Add(("    {0,-14} " -f $it.K) + (Get-BarStr $it.P 28 -Plain) + " $($it.V)") }
            'kv'   { $flag = ''; if ($it.S -eq 'warn') { $flag = '  [!]' } elseif ($it.S -eq 'bad') { $flag = '  [X]' }; $out.Add(("    {0,-$KeyW} : {1}{2}" -f $it.K, $it.V, $flag)) }
        }
    }
    $out
}

# ================================================================== LOOKUPS
$PciVendors = @{
    '10DE' = 'NVIDIA'; '1002' = 'AMD/ATI'; '1022' = 'AMD'; '8086' = 'Intel'; '10EC' = 'Realtek'; '14E4' = 'Broadcom'
    '1B21' = 'ASMedia'; '144D' = 'Samsung'; '15B7' = 'SanDisk/WD'; '1C5C' = 'SK hynix'; '1987' = 'Phison'; '126F' = 'Silicon Motion'
    '1E0F' = 'KIOXIA'; '1CC1' = 'ADATA'; '2646' = 'Kingston'; '1344' = 'Micron/Crucial'; '1E4B' = 'MAXIO'; '1179' = 'Toshiba'
    '168C' = 'Qualcomm Atheros'; '17CB' = 'Qualcomm'; '1969' = 'Qualcomm Atheros (Killer)'; '1102' = 'Creative'; '1106' = 'VIA'
    '197B' = 'JMicron'; '1912' = 'Renesas'; '14C3' = 'MediaTek'; '1D6A' = 'Aquantia/Marvell'; '1C00' = 'ASIX'
}
$AibVendors = @{
    '1043' = 'ASUS'; '1462' = 'MSI'; '1458' = 'Gigabyte'; '3842' = 'EVGA'; '19DA' = 'ZOTAC'; '1569' = 'Palit'; '10B0' = 'Gainward'
    '1B4C' = 'GALAX / KFA2'; '196E' = 'PNY'; '10DE' = 'NVIDIA (Founders Edition)'; '1DA2' = 'Sapphire'; '148C' = 'PowerColor'
    '1682' = 'XFX'; '1849' = 'ASRock'; '7377' = 'Colorful'; '1002' = 'AMD (reference)'; '8086' = 'Intel (reference)'; '17AA' = 'Lenovo'
    '1028' = 'Dell'; '103C' = 'HP'; '1025' = 'Acer'; '152D' = 'Quanta'; '1558' = 'Clevo'; '1D05' = 'Tongfang'; '1D72' = 'Xiaomi'; '144D' = 'Samsung'
}
$JedecRam = @{
    '04CB' = 'ADATA / XPG'; '029E' = 'Corsair'; '04CD' = 'G.Skill'; '059B' = 'Crucial'; '859B' = 'Crucial'; 'CE00' = 'Samsung'; '80CE' = 'Samsung'
    'AD00' = 'SK hynix'; '80AD' = 'SK hynix'; '2C00' = 'Micron'; '802C' = 'Micron'; '0198' = 'Kingston'; '8198' = 'Kingston'; '04EF' = 'Team Group'
}
$EdidVendors = @{
    'SAM' = 'Samsung'; 'GSM' = 'LG'; 'DEL' = 'Dell'; 'AUS' = 'ASUS'; 'ACR' = 'Acer'; 'AOC' = 'AOC'; 'BNQ' = 'BenQ'; 'MSI' = 'MSI'
    'GBT' = 'Gigabyte'; 'HPN' = 'HP'; 'HWP' = 'HP'; 'LEN' = 'Lenovo'; 'VSC' = 'ViewSonic'; 'PHL' = 'Philips'; 'XMI' = 'Xiaomi'
    'SNY' = 'Sony'; 'BOE' = 'BOE'; 'AUO' = 'AU Optronics'; 'CMN' = 'Innolux'; 'SHP' = 'Sharp'; 'LGD' = 'LG Display'; 'IVM' = 'iiyama'; 'HKC' = 'HKC'
}
$ChassisMap = @{ 1 = 'Other'; 2 = 'Unknown'; 3 = 'Desktop'; 4 = 'Low-profile desktop'; 5 = 'Pizza box'; 6 = 'Mini tower'; 7 = 'Tower'; 8 = 'Portable'
    9 = 'Laptop'; 10 = 'Notebook'; 11 = 'Handheld'; 13 = 'All-in-one'; 14 = 'Sub-notebook'; 30 = 'Tablet'; 31 = 'Convertible'; 32 = 'Detachable'; 35 = 'Mini PC'; 36 = 'Stick PC' }
$MemTypes = @{ 20 = 'DDR'; 21 = 'DDR2'; 24 = 'DDR3'; 26 = 'DDR4'; 27 = 'LPDDR'; 28 = 'LPDDR2'; 29 = 'LPDDR3'; 30 = 'LPDDR4'; 34 = 'DDR5'; 35 = 'LPDDR5' }
$FormFactors = @{ 8 = 'DIMM'; 12 = 'SO-DIMM'; 13 = 'SRIMM'; 9 = 'TSOP' }
$OutputTech = @{ -1 = 'Other'; 0 = 'VGA'; 1 = 'S-Video'; 2 = 'Composite'; 3 = 'Component'; 4 = 'DVI'; 5 = 'HDMI'; 6 = 'LVDS'; 10 = 'DisplayPort'; 11 = 'DisplayPort (embedded)'; 15 = 'Miracast'; 16 = 'Indirect' }
$GT = @{ 1 = '2.5 GT/s'; 2 = '5 GT/s'; 3 = '8 GT/s'; 4 = '16 GT/s'; 5 = '32 GT/s'; 6 = '64 GT/s' }

# ================================================================== DATA HELPERS
function Q([string]$Class, [string]$Ns = 'root\cimv2', [string]$Filter) {
    $p = @{ ClassName = $Class; Namespace = $Ns; ErrorAction = 'Stop' }
    if ($Filter) { $p.Filter = $Filter }
    try { @(Get-CimInstance @p) } catch { @() }
}

function Format-Bytes([double]$b) {
    if ($b -ge 1TB) { '{0:N2} TB' -f ($b / 1TB) } elseif ($b -ge 1GB) { '{0:N2} GB' -f ($b / 1GB) }
    elseif ($b -ge 1MB) { '{0:N0} MB' -f ($b / 1MB) } elseif ($b -ge 1KB) { '{0:N0} KB' -f ($b / 1KB) } else { "$b B" }
}
function Format-Size([uint64]$b) {   # compact power-of-two size for BARs
    if ($b -ge 1GB) { '{0:0.##} GB' -f ($b / 1GB) } elseif ($b -ge 1MB) { '{0:0.##} MB' -f ($b / 1MB) } elseif ($b -ge 1KB) { '{0:0.##} KB' -f ($b / 1KB) } else { "$b B" }
}
function Format-Ranges([int[]]$Nums) {
    $list = @($Nums | Sort-Object -Unique); if (-not $list.Count) { return '' }
    $parts = @(); $s = $list[0]; $p = $list[0]
    for ($i = 1; $i -le $list.Count; $i++) {
        if ($i -lt $list.Count -and $list[$i] -eq $p + 1) { $p = $list[$i]; continue }
        if ($s -eq $p) { $parts += "$s" } else { $parts += "$s-$p" }
        if ($i -lt $list.Count) { $s = $list[$i]; $p = $s }
    }
    $parts -join ','
}
function Get-RegText($v) {
    if ($null -eq $v) { return $null }
    if ($v -is [byte[]]) { return ([Text.Encoding]::Unicode.GetString($v)).Trim([char]0, ' ') }
    "$v".Trim()
}
function Convert-U16($a) { if (-not $a) { return '' }; -join ($a | Where-Object { $_ -ne 0 } | ForEach-Object { [char][int]$_ }) }

function Get-PciIds([string]$Id) {
    if ($Id -match 'VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})(?:&SUBSYS_([0-9A-F]{4})([0-9A-F]{4}))?(?:&REV_([0-9A-F]{2}))?') {
        [pscustomobject]@{ Ven = $Matches[1].ToUpper(); Dev = $Matches[2].ToUpper(); SubDev = "$($Matches[3])".ToUpper(); SubVen = "$($Matches[4])".ToUpper(); Rev = "$($Matches[5])".ToUpper() }
    }
}
function Get-VendorName([string]$Ven) { $n = $PciVendors[$Ven]; if ($n) { $n } else { 'unknown vendor' } }

$LinkKeys = 'DEVPKEY_PciDevice_CurrentLinkSpeed', 'DEVPKEY_PciDevice_CurrentLinkWidth', 'DEVPKEY_PciDevice_MaxLinkSpeed', 'DEVPKEY_PciDevice_MaxLinkWidth'
$script:PropCache = @{}
function Import-DeviceProps([string[]]$Ids, [string[]]$Keys) {   # one batched call instead of one per device
    if (-not $Ids.Count) { return }
    Get-PnpDeviceProperty -InstanceId $Ids -KeyName $Keys -ErrorAction SilentlyContinue | ForEach-Object {
        if (-not $script:PropCache.ContainsKey($_.InstanceId)) { $script:PropCache[$_.InstanceId] = @{} }
        $script:PropCache[$_.InstanceId][$_.KeyName] = $_.Data
    }
}
function Get-DevProp([string]$Id, [string]$Key) {
    $c = $script:PropCache[$Id]
    if ($c -and $c.ContainsKey($Key)) { return $c[$Key] }
    (Get-PnpDeviceProperty -InstanceId $Id -KeyName $Key -ErrorAction SilentlyContinue).Data
}

function Get-PcieLink([string]$Id) {
    $p = $script:PropCache[$Id]
    if (-not $p) {
        $p = @{}
        Get-PnpDeviceProperty -InstanceId $Id -KeyName $LinkKeys -ErrorAction SilentlyContinue | ForEach-Object { $p[$_.KeyName] = $_.Data }
    }
    $cs = $p['DEVPKEY_PciDevice_CurrentLinkSpeed']; $ms = $p['DEVPKEY_PciDevice_MaxLinkSpeed']
    if ($null -eq $cs -or $null -eq $ms -or [int]$ms -eq 0) { return $null }
    [pscustomobject]@{ CurGen = [int]$cs; CurW = [int]$p['DEVPKEY_PciDevice_CurrentLinkWidth']; MaxGen = [int]$ms; MaxW = [int]$p['DEVPKEY_PciDevice_MaxLinkWidth'] }
}
function Format-Link($l) {
    if (-not $l) { return $null }
    "Gen$($l.CurGen) x$($l.CurW) ($($GT[$l.CurGen]))  |  max Gen$($l.MaxGen) x$($l.MaxW)"
}
function Get-MsiMode([string]$Id) {
    $base = "HKLM:\SYSTEM\CurrentControlSet\Enum\$Id\Device Parameters\Interrupt Management"
    $m = Get-ItemProperty -LiteralPath "$base\MessageSignaledInterruptProperties" -ErrorAction SilentlyContinue
    $a = Get-ItemProperty -LiteralPath "$base\Affinity Policy" -ErrorAction SilentlyContinue
    $txt = 'Line-based (INTx)'
    if ($m -and $m.MSISupported -eq 1) { $txt = 'MSI'; if ($m.MessageNumberLimit) { $txt += " (limit $($m.MessageNumberLimit))" } }
    if ($a -and $null -ne $a.DevicePriority) { $txt += "  priority $(@('undefined','low','normal','high')[[int]$a.DevicePriority])" }
    $txt
}

function Build-BarMap {
    $map = @{}; $mem = @{}
    foreach ($m in (Q Win32_DeviceMemoryAddress)) { $mem[[string]$m.StartingAddress] = $m }
    foreach ($a in (Q Win32_PNPAllocatedResource)) {
        $ant = $a.Antecedent
        if (-not $ant -or $ant.CimSystemProperties.ClassName -ne 'Win32_DeviceMemoryAddress') { continue }
        $m = $mem[[string]$ant.StartingAddress]; if (-not $m) { continue }
        $dev = [string]$a.Dependent.DeviceID
        $size = [uint64]$m.EndingAddress - [uint64]$m.StartingAddress + 1
        if (-not $map.ContainsKey($dev)) { $map[$dev] = New-Object System.Collections.Generic.List[uint64] }
        $map[$dev].Add($size)
    }
    $map
}
function Get-Bars([string]$Id) { $l = $script:BarMap[$Id]; if ($l) { @($l | Sort-Object -Descending) } else { @() } }

function Get-SmiExe {
    @("$env:SystemRoot\System32\nvidia-smi.exe", "$env:ProgramFiles\NVIDIA Corporation\NVSMI\nvidia-smi.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
}
function Get-SmiMap {
    $exe = Get-SmiExe; if (-not $exe) { return $null }
    $lines = & $exe -q 2>$null
    if (-not $lines) { return $null }
    $stack = @{}; $map = [ordered]@{}
    foreach ($ln in $lines) {
        if (-not $ln.Trim() -or $ln -match '^\s*=+') { continue }
        $lvl = [int][Math]::Floor(($ln.Length - $ln.TrimStart().Length) / 4)
        if ($ln -match '^\s*(.+?)\s+:\s?(.*)$') {
            $path = $Matches[1].Trim()
            if ($lvl -gt 0) { $path = ((0..($lvl - 1) | ForEach-Object { $stack[$_] }) -join '/') + '/' + $path }
            if (-not $map.Contains($path)) { $map[$path] = ($Matches[2] -replace '\s*\[Deprecated.*$', '').Trim() }
        } else {
            $stack[$lvl] = $ln.Trim()
            foreach ($k in @($stack.Keys)) { if ($k -gt $lvl) { $stack.Remove($k) } }
        }
    }
    $map
}
function Smi([string[]]$Suffix) {
    if (-not $script:SmiMap) { return $null }
    foreach ($s in $Suffix) {
        foreach ($k in $script:SmiMap.Keys) {
            if ($k -eq $s -or $k.EndsWith('/' + $s, [StringComparison]::OrdinalIgnoreCase)) {
                $v = $script:SmiMap[$k]; if ($v -and $v -ne 'N/A' -and $v -ne 'Requested functionality has been deprecated') { return $v }
            }
        }
    }
    $null
}

# ================================================================== PROBES
function Probe-Init {
    $script:PnpAll = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue)
    $pci = @($script:PnpAll | Where-Object { $_.InstanceId -like 'PCI\*' } | ForEach-Object { $_.InstanceId })
    Import-DeviceProps $pci $LinkKeys
    $other = @($script:PnpAll | Where-Object { $_.Class -in 'DiskDrive', 'Mouse', 'Keyboard' } | ForEach-Object { $_.InstanceId })
    Import-DeviceProps $other @('DEVPKEY_Device_Parent')
    $script:BarMap = Build-BarMap
    $script:SmiMap = Get-SmiMap
    $script:LpType = @{}
}

function Probe-System {
    $cs = Q Win32_ComputerSystem | Select-Object -First 1
    $csp = Q Win32_ComputerSystemProduct | Select-Object -First 1
    $bb = Q Win32_BaseBoard | Select-Object -First 1
    $bios = Q Win32_BIOS | Select-Object -First 1
    $enc = Q Win32_SystemEnclosure | Select-Object -First 1
    $cpu = Q Win32_Processor | Select-Object -First 1

    Sec 'SYSTEM, MOTHERBOARD & FIRMWARE'
    KV 'System manufacturer' $cs.Manufacturer
    KV 'System model' $cs.Model
    KV 'System family' $cs.SystemFamily
    KV 'System SKU' $cs.SystemSKUNumber
    KV 'Product UUID' $csp.UUID
    if ($enc) { KV 'Chassis type' (@($enc.ChassisTypes | ForEach-Object { $ChassisMap[[int]$_] })) }

    Sub 'Motherboard'
    KV 'Manufacturer' $bb.Manufacturer
    KV 'Model' $bb.Product
    KV 'Revision' $bb.Version
    KV 'Serial number' $bb.SerialNumber
    $chip = $script:PnpAll | Where-Object { $_.FriendlyName -match 'LPC|eSPI' } | Select-Object -First 1
    if ($chip) {
        $ids = Get-PciIds $chip.InstanceId
        KV 'Chipset' (($chip.FriendlyName -replace '\s*(LPC|eSPI).*$', '') + "  [PCI $($ids.Ven):$($ids.Dev)]")
    }

    Sub 'Firmware (BIOS / UEFI)'
    KV 'BIOS vendor' $bios.Manufacturer
    KV 'BIOS version' $bios.SMBIOSBIOSVersion
    if ($bios.ReleaseDate) {
        $age = ((Get-Date) - $bios.ReleaseDate).TotalDays / 365
        if ($age -gt 2) { KV 'BIOS date' ($bios.ReleaseDate.ToString('yyyy-MM-dd') + '  (over 2 years old - check for a BIOS update)') 'warn' }
        else { KV 'BIOS date' $bios.ReleaseDate.ToString('yyyy-MM-dd') }
    }
    KV 'SMBIOS version' "$($bios.SMBIOSMajorVersion).$($bios.SMBIOSMinorVersion)"
    if ($bios.EmbeddedControllerMajorVersion -and $bios.EmbeddedControllerMajorVersion -ne 255) {
        KV 'Embedded controller fw' "$($bios.EmbeddedControllerMajorVersion).$($bios.EmbeddedControllerMinorVersion)"
    }
    if ($Native) {
        $ft = [NN8T.Sys]::FirmwareType()
        if ($ft -eq 2) { KV 'Boot firmware' 'UEFI' 'ok' } elseif ($ft -eq 1) { KV 'Boot firmware' 'Legacy BIOS (CSM) - Resizable BAR needs UEFI' 'warn' }
    }
    $sbk = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue
    if ($sbk) { if ($sbk.UEFISecureBootEnabled -eq 1) { KV 'Secure Boot' 'ON' 'ok' } else { KV 'Secure Boot' 'OFF' } }
    $tpm = Q Win32_Tpm 'root\cimv2\security\microsofttpm' | Select-Object -First 1
    if ($tpm) {
        KV 'TPM' ("version $(($tpm.SpecVersion -split ',')[0])  |  $($tpm.ManufacturerIdTxt)  fw $($tpm.ManufacturerVersion)") 'ok'
    } elseif (-not $IsAdmin) { KV 'TPM' 'needs admin to read' 'dim' } else { KV 'TPM' 'not found / disabled' 'warn' }
    if ($cs.HypervisorPresent) { KV 'CPU virtualization' 'ENABLED (hypervisor is running)' 'ok' }
    elseif ($cpu.VirtualizationFirmwareEnabled) { KV 'CPU virtualization' 'ENABLED in firmware' 'ok' }
    else { KV 'CPU virtualization' 'DISABLED in BIOS (VT-x / SVM)' }
}

function Probe-CPU {
    $c = Q Win32_Processor | Select-Object -First 1
    Sec 'PROCESSOR (CPU)'
    KV 'Model' $c.Name
    KV 'Vendor' $c.Manufacturer
    KV 'Architecture' (@{ 0 = 'x86'; 5 = 'ARM'; 9 = 'x64'; 12 = 'ARM64' }[[int]$c.Architecture])
    if ($c.Description -match 'Family (\d+) Model (\d+) Stepping (\d+)') {
        KV 'Family / Model / Stepping' ('{0} (0x{0:X}) / {1} (0x{1:X}) / {2}' -f [int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
    }
    if ($c.ProcessorId -and $c.ProcessorId.Length -ge 16) {
        KV 'CPUID signature (EAX=1)' ('0x' + $c.ProcessorId.Substring(8))
        KV 'CPUID feature bits (EDX)' ('0x' + $c.ProcessorId.Substring(0, 8))
    }
    $ck = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue
    if ($ck) {
        $ur = $ck.'Update Revision'
        if ($ur -is [byte[]] -and $ur.Length -ge 8) {
            $rev = [BitConverter]::ToUInt32($ur, 4); if ($rev -eq 0) { $rev = [BitConverter]::ToUInt32($ur, 0) }
            KV 'Microcode revision' ('0x{0:X}' -f $rev)
        }
        KV 'Nominal clock (firmware)' "$($ck.'~MHz') MHz"
    }
    KV 'Socket' $c.SocketDesignation
    KV 'Base clock' "$($c.MaxClockSpeed) MHz"
    KV 'Bus clock (BCLK)' "$($c.ExtClock) MHz"
    if ($c.CurrentVoltage) { KV 'Voltage (SMBIOS)' ('{0:N1} V' -f ($c.CurrentVoltage / 10)) }
    KV 'Cores / threads' "$($c.NumberOfCores) cores / $($c.NumberOfLogicalProcessors) threads"

    # cache
    $l1 = (Q Win32_CacheMemory | Where-Object { $_.Purpose -like 'L1*' } | Measure-Object InstalledSize -Sum).Sum
    if ($l1) { KV 'L1 cache (total)' "$l1 KB" }
    if ($c.L2CacheSize) { KV 'L2 cache (total)' (Format-Bytes ($c.L2CacheSize * 1KB)) }
    if ($c.L3CacheSize) { KV 'L3 cache (shared)' (Format-Bytes ($c.L3CacheSize * 1KB)) }

    # instruction sets
    if ($Native) {
        $feat = [ordered]@{ 'SSE3' = 13; 'SSSE3' = 36; 'SSE4.1' = 37; 'SSE4.2' = 38; 'AVX' = 39; 'AVX2' = 40; 'AVX-512F' = 41; 'RDRAND' = 28; 'NX' = 12; 'SLAT' = 20 }
        $yes = @(); $no = @()
        foreach ($k in $feat.Keys) { if ([NN8T.Sys]::IsProcessorFeaturePresent([uint32]$feat[$k])) { $yes += $k } else { $no += $k } }
        KV 'Instruction sets' ($yes -join ' ') 'ok'
        if ($no.Count) { KV 'Not available' ($no -join ' ') 'dim' }
    }

    # hybrid topology (P-cores / E-cores) from CPU sets
    if ($Native) {
        $b = [NN8T.Sys]::CpuSets(); $o = 0; $sets = @()
        while ($o + 20 -le $b.Length) {
            $size = [BitConverter]::ToInt32($b, $o); if ($size -le 0) { break }
            $sets += [pscustomobject]@{ LP = [int]$b[$o + 14]; Core = [int]$b[$o + 15]; LLC = [int]$b[$o + 16]; Eff = [int]$b[$o + 18] }
            $o += $size
        }
        $classes = @($sets | Group-Object Eff | Sort-Object { [int]$_.Name } -Descending)
        Sub 'Core topology'
        if ($classes.Count -gt 1) {
            KV 'Hybrid architecture' 'YES (performance + efficiency cores)' 'ok'
            for ($i = 0; $i -lt $classes.Count; $i++) {
                $g = $classes[$i]
                if ($i -eq 0) { $lbl = 'P'; $name = 'P-cores (performance)' } elseif ($i -eq $classes.Count - 1) { $lbl = 'E'; $name = 'E-cores (efficiency)' } else { $lbl = "C$i"; $name = "Class $($g.Name) cores" }
                $cores = @($g.Group | Select-Object -ExpandProperty Core -Unique).Count
                $lps = @($g.Group | ForEach-Object { $_.LP })
                foreach ($lp in $lps) { $script:LpType[$lp] = $lbl }
                KV $name "$cores cores / $($lps.Count) threads  ->  logical CPUs $(Format-Ranges $lps)"
            }
        } elseif ($sets.Count) {
            KV 'Hybrid architecture' 'no (all cores identical)'
            foreach ($s in $sets) { $script:LpType[$s.LP] = 'C' }
        }
        $smt = @($sets | Group-Object Core | Where-Object { $_.Count -gt 1 }).Count
        if ($sets.Count) { if ($smt) { KV 'Hyper-Threading / SMT' 'ON' 'ok' } else { KV 'Hyper-Threading / SMT' 'OFF or not supported' } }
    }

    # live per-thread readings
    Sub 'Live reading (1 second sample)'
    $null = Q Win32_PerfFormattedData_Counters_ProcessorInformation
    Start-Sleep -Milliseconds 1000
    $pi = @(Q Win32_PerfFormattedData_Counters_ProcessorInformation | Where-Object { $_.Name -notmatch '_Total' } |
            Sort-Object { [int](($_.Name -split ',')[1]) })
    if ($pi.Count) {
        $mhzList = @()
        foreach ($p in $pi) {
            $lp = [int](($p.Name -split ',')[1])
            $mhz = [int]($p.ProcessorFrequency * $p.PercentProcessorPerformance / 100)
            $util = [Math]::Min(100, [double]$p.PercentProcessorUtility)
            $mhzList += $mhz
            $t = $script:LpType[$lp]; if (-not $t) { $t = '-' }
            Bar ('CPU {0,2} [{1}]' -f $lp, $t) $util ('{0,3:N0}%  {1,5} MHz' -f $util, $mhz)
        }
        KV 'Effective clock now' ('avg {0:N0} MHz  |  peak {1:N0} MHz' -f ($mhzList | Measure-Object -Average).Average, ($mhzList | Measure-Object -Maximum).Maximum)
    }
}

function Probe-Memory {
    $sticks = @(Q Win32_PhysicalMemory)
    $arr = Q Win32_PhysicalMemoryArray | Select-Object -First 1
    $os = Q Win32_OperatingSystem | Select-Object -First 1
    Sec 'MEMORY (RAM)'
    $total = ($sticks | Measure-Object Capacity -Sum).Sum
    KV 'Installed' (Format-Bytes $total)
    KV 'Usable by Windows' (Format-Bytes ($os.TotalVisibleMemorySize * 1KB))
    if ($arr) {
        KV 'Slots used' "$($sticks.Count) of $($arr.MemoryDevices)"
        if ($arr.MaxCapacityEx) { KV 'Board max capacity' (Format-Bytes ($arr.MaxCapacityEx * 1KB)) }
    }
    if ($sticks.Count) {
        $tc = [int]$sticks[0].SMBIOSMemoryType
        KV 'Memory type' $MemTypes[$tc]
        $cfg = ($sticks | Measure-Object ConfiguredClockSpeed -Minimum).Minimum
        $rated = ($sticks | Measure-Object Speed -Maximum).Maximum
        if ($cfg -and $rated -and $cfg -lt $rated) { KV 'Running speed' "$cfg MT/s  (modules rated $rated MT/s - enable XMP / EXPO in BIOS)" 'warn' }
        elseif (($tc -eq 26 -and $cfg -le 2666) -or ($tc -eq 34 -and $cfg -le 4800)) { KV 'Running speed' "$cfg MT/s  (JEDEC base speed - XMP / EXPO is probably OFF)" 'warn' }
        else { KV 'Running speed' "$cfg MT/s" 'ok' }

        $chans = @($sticks | ForEach-Object {
                if ($_.DeviceLocator -match '(?i)controller\s*(\d)') { [string][char](65 + [int]$Matches[1]) }
                elseif ($_.DeviceLocator -match '(?i)channel\s*([a-h])') { $Matches[1].ToUpper() }
                elseif ($_.DeviceLocator -match '(?i)^(?:DIMM|CH)[_ ]?([a-h])') { $Matches[1].ToUpper() }
            } | Select-Object -Unique)
        if ($sticks.Count -eq 1) { KV 'Channel mode' 'SINGLE-channel (1 stick) - 2 sticks roughly double bandwidth' 'warn' }
        elseif ($chans.Count -ge 2) { KV 'Channel mode' "Dual / multi-channel (channels $($chans -join ', '))" 'ok' }
        elseif ($chans.Count -eq 1) { KV 'Channel mode' "all sticks on channel $($chans[0]) - check slot placement" 'warn' }
        else { KV 'Channel mode' "multi-channel likely ($($sticks.Count) sticks)" }

        foreach ($s in $sticks) {
            Sub "Slot $($s.DeviceLocator)  ($($s.BankLabel))"
            $mf = "$($s.Manufacturer)".Trim(); $mn = $JedecRam[$mf.ToUpper()]
            if ($mn) { KV 'Manufacturer' "$mn  (JEDEC $mf)" } else { KV 'Manufacturer' $mf }
            KV 'Part number' $s.PartNumber
            KV 'Serial number' $s.SerialNumber
            KV 'Capacity' (Format-Bytes $s.Capacity)
            KV 'Type / form factor' "$($MemTypes[[int]$s.SMBIOSMemoryType]) $($FormFactors[[int]$s.FormFactor])"
            KV 'Rated / configured speed' "$($s.Speed) / $($s.ConfiguredClockSpeed) MT/s"
            if ($s.ConfiguredVoltage) { KV 'Voltage (cfg / min / max)' ('{0:N3} / {1:N3} / {2:N3} V' -f ($s.ConfiguredVoltage / 1000), ($s.MinVoltage / 1000), ($s.MaxVoltage / 1000)) }
            if ($s.Attributes) { KV 'Ranks' $s.Attributes }
            KV 'Data / total width' "$($s.DataWidth) / $($s.TotalWidth) bit"
        }
    }

    Sub 'Live memory state'
    $m = Q Win32_PerfFormattedData_PerfOS_Memory | Select-Object -First 1
    $tot = $os.TotalVisibleMemorySize * 1KB; $free = $os.FreePhysicalMemory * 1KB
    Bar 'In use' (100 * ($tot - $free) / $tot) ('{0} of {1}' -f (Format-Bytes ($tot - $free)), (Format-Bytes $tot))
    if ($m) {
        KV 'Available' (Format-Bytes $m.AvailableBytes)
        KV 'Standby cache (total)' (Format-Bytes ([double]$m.StandbyCacheCoreBytes + $m.StandbyCacheNormalPriorityBytes + $m.StandbyCacheReserveBytes))
        KV 'Free & zeroed pages' (Format-Bytes $m.FreeAndZeroPageListBytes)
        KV 'Modified pages' (Format-Bytes $m.ModifiedPageListBytes)
        KV 'Committed / limit' ('{0} / {1}' -f (Format-Bytes $m.CommittedBytes), (Format-Bytes $m.CommitLimit))
        KV 'Paged / non-paged pool' ('{0} / {1}' -f (Format-Bytes $m.PoolPagedBytes), (Format-Bytes $m.PoolNonpagedBytes))
        KV 'Hard page reads / sec' $m.PagesPersec
    }
    foreach ($pf in (Q Win32_PageFileUsage)) { KV "Page file $($pf.Name)" ("size $($pf.AllocatedBaseSize) MB  |  used $($pf.CurrentUsage) MB  |  peak $($pf.PeakUsage) MB") }
}

function Probe-GPU {
    Sec 'GRAPHICS (GPU)'
    $classRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
    $regs = @(Get-ChildItem $classRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' } |
              ForEach-Object { Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue })
    $vcs = @(Q Win32_VideoController | Where-Object { $_.PNPDeviceID -like 'PCI\*' })
    if (-not $vcs.Count) { Note 'no PCI graphics adapter found'; return }
    foreach ($vc in $vcs) {
        $ids = Get-PciIds $vc.PNPDeviceID
        Sub $vc.Name
        KV 'GPU vendor' "$(Get-VendorName $ids.Ven)  (0x$($ids.Ven))"
        KV 'Device ID / revision' "0x$($ids.Dev)  rev 0x$($ids.Rev)"
        $aib = $AibVendors[$ids.SubVen]; if (-not $aib) { $aib = 'unknown' }
        KV 'Card maker (subsystem)' "$aib  (0x$($ids.SubVen), subsys 0x$($ids.SubDev))"
        $reg = $regs | Where-Object { $_.MatchingDeviceId -and $vc.PNPDeviceID -like ($_.MatchingDeviceId + '*') } | Select-Object -First 1
        $vram = $null
        if ($reg) {
            $vram = $reg.'HardwareInformation.qwMemorySize'
            if (-not $vram) { $mv = $reg.'HardwareInformation.MemorySize'; if ($mv -is [byte[]]) { $vram = [BitConverter]::ToUInt32($mv, 0) } else { $vram = $mv } }
            KV 'Chip type' (Get-RegText $reg.'HardwareInformation.ChipType')
            KV 'VBIOS (driver registry)' (Get-RegText $reg.'HardwareInformation.BiosString')
        }
        if ($vram) { KV 'Dedicated VRAM' (Format-Bytes ([double]$vram)) }
        $dv = $vc.DriverVersion
        if ($ids.Ven -eq '10DE' -and $dv -match '^\d+\.\d+\.(\d+)\.(\d+)$') {
            $n = ($Matches[1] + $Matches[2].PadLeft(4, '0')); $n = $n.Substring($n.Length - 5)
            $dv = "$dv  (NVIDIA $($n.Substring(0, 3)).$($n.Substring(3)))"
        }
        KV 'Driver version' $dv
        if ($vc.DriverDate) { KV 'Driver date' $vc.DriverDate.ToString('yyyy-MM-dd') }
        if ($vc.CurrentHorizontalResolution) { KV 'Output mode' "$($vc.CurrentHorizontalResolution)x$($vc.CurrentVerticalResolution) @ $($vc.CurrentRefreshRate) Hz, $($vc.CurrentBitsPerPixel)-bit" }

        $link = Get-PcieLink $vc.PNPDeviceID
        if ($link) {
            $st = ''; $extra = ''
            if ($link.CurW -lt $link.MaxW) { $st = 'warn'; $extra = '  (running with fewer lanes than supported!)' }
            elseif ($link.CurGen -lt $link.MaxGen) { $extra = '  (lower gen at idle is normal power saving)' }
            KV 'PCIe link' ((Format-Link $link) + $extra) $st
        }
        KV 'Interrupt mode' (Get-MsiMode $vc.PNPDeviceID)

        $bars = Get-Bars $vc.PNPDeviceID
        $isNv = ($ids.Ven -eq '10DE' -and $script:SmiMap)
        $bar1Mb = 0
        if ($isNv -and (Smi 'BAR1 Memory Usage/Total') -match '(\d+)') { $bar1Mb = [int]$Matches[1] }
        $barTxt = @()
        if ($bar1Mb) { $barTxt += "BAR1 $(Format-Size ([uint64]$bar1Mb * 1MB)) (VRAM aperture)" }
        $barTxt += @($bars | ForEach-Object { Format-Size $_ })
        if ($barTxt.Count) { KV 'PCI BARs (memory windows)' ($barTxt -join '  +  ') }

        $discrete = $ids.Ven -in '10DE', '1002' -or ($ids.Ven -eq '8086' -and $vc.Name -match 'Arc')
        if ($discrete) {
            $big = 0; if ($bars.Count) { $big = [uint64]$bars[0] }
            if ($bar1Mb -gt 256 -or $big -gt 256MB) {
                $sz = if ($bar1Mb) { Format-Size ([uint64]$bar1Mb * 1MB) } else { Format-Size $big }
                KV 'Resizable BAR' "ENABLED  (CPU can address $sz of VRAM at once)" 'ok'
            } elseif ($bar1Mb) {
                KV 'Resizable BAR' 'DISABLED (256 MB window) - enable Above 4G Decoding + Re-Size BAR in BIOS' 'warn'
            } else {
                KV 'Resizable BAR' 'not readable here (64-bit BAR is hidden from WMI) - check the GPU control panel' 'dim'
            }
        }

        if ($isNv) {
            Sub "$($vc.Name)  -  NVIDIA deep readings (nvidia-smi)"
            KV 'Architecture' (Smi 'Product Architecture')
            KVo 'GPU part number' (Smi 'GPU Part Number')
            KVo 'Board part number' (Smi 'Board Part Number')
            KV 'VBIOS version' (Smi 'VBIOS Version')
            KV 'InfoROM image' (Smi 'Inforom Version/Image Version')
            KV 'GPU UUID' (Smi 'GPU UUID')
            KV 'Driver model' (Smi 'Driver Model/Current')
            KVo 'CUDA version' (Smi 'CUDA UMD Version', 'CUDA Version')
            KV 'PCI bus id' (Smi 'Bus Id')
            KV 'PCIe gen (now / max)' ("$(Smi 'PCIe Generation/Current') / $(Smi 'PCIe Generation/Max')")
            KV 'PCIe width (now / max)' ("$(Smi 'Link Width/Current') / $(Smi 'Link Width/Max')")
            KV 'PCIe replay errors' (Smi 'Replays Since Reset')
            KV 'BAR1 aperture' ("$(Smi 'BAR1 Memory Usage/Total')  (used $(Smi 'BAR1 Memory Usage/Used'))")
            KV 'VRAM (total / used)' ("$(Smi 'FB Memory Usage/Total') / $(Smi 'FB Memory Usage/Used')")
            KV 'Performance state' (Smi 'Performance State')
            KV 'GPU / memory load' ("$(Smi 'Utilization/Gpu') / $(Smi 'Utilization/Memory')")
            KV 'Encoder / decoder load' ("$(Smi 'Utilization/Encoder') / $(Smi 'Utilization/Decoder')")
            KV 'Temperature' (Smi 'Temperature/GPU Current Temp')
            KVo 'Temperature target' (Smi 'GPU Target Temperature Specification', 'GPU Target Temperature')
            KVo 'Headroom to thermal limit' (Smi 'GPU Current T.Limit Temp')
            KVo 'Slowdown / shutdown temp' ("$(Smi 'GPU Slowdown Temp') / $(Smi 'GPU Shutdown Temp')")
            KVo 'Memory temperature' (Smi 'Memory Current Temp')
            KV 'Fan speed' (Smi 'Fan Speed')
            KV 'Power draw' (Smi 'Instantaneous Power Draw', 'Average Power Draw', 'Power Draw')
            KV 'Power limit (now/default/max)' ("$(Smi 'Current Power Limit', 'Power Limit') / $(Smi 'Default Power Limit') / $(Smi 'Max Power Limit')")
            KV 'Clocks now (core / mem)' ("$(Smi 'Clocks/Graphics') / $(Smi 'Clocks/Memory')")
            KV 'Max clocks (core / mem)' ("$(Smi 'Max Clocks/Graphics') / $(Smi 'Max Clocks/Memory')")
            $active = @($script:SmiMap.Keys | Where-Object { $_ -match '/Clocks (Event|Throttle) Reasons/' -and $script:SmiMap[$_] -eq 'Active' } | ForEach-Object { ($_ -split '/')[-1] })
            if ($active.Count) { KV 'Clock limiters active' ($active -join ', ') } else { KV 'Clock limiters active' 'none' 'ok' }
        }
    }
}

function Probe-Displays {
    Sec 'DISPLAYS & MONITORS'
    if ($Native) {
        foreach ($d in [NN8T.Sys]::Displays()) {
            $f = $d -split '\|'
            $prim = ''; if ($f[9]) { $prim = '  [primary]' }
            Sub "$($f[0])  on $($f[1])$prim"
            KV 'Current mode' "$($f[2])x$($f[3]) @ $($f[4]) Hz, $($f[5])-bit"
            if ([int]$f[4] -lt [int]$f[6]) { KV 'Refresh rate' "running $($f[4]) Hz but the screen supports $($f[6]) Hz! (Settings > Display > Advanced)" 'bad' }
            else { KV 'Refresh rate' "$($f[4]) Hz (max available at this resolution)" 'ok' }
            KV 'Max resolution offered' "$($f[7])x$($f[8])"
        }
    }
    $ids = Q WmiMonitorID 'root\wmi'
    $basic = Q WmiMonitorBasicDisplayParams 'root\wmi'
    $conn = Q WmiMonitorConnectionParams 'root\wmi'
    foreach ($m in $ids) {
        $name = Convert-U16 $m.UserFriendlyName; if (-not $name) { $name = 'Monitor' }
        Sub "Monitor (EDID): $name"
        $code = Convert-U16 $m.ManufacturerName; $vn = $EdidVendors[$code]
        if ($vn) { KV 'Manufacturer' "$vn  (EDID $code)" } else { KV 'Manufacturer' "EDID $code" }
        KV 'Product code' (Convert-U16 $m.ProductCodeID)
        KV 'Serial number' (Convert-U16 $m.SerialNumberID)
        if ($m.YearOfManufacture) { KV 'Manufactured' "week $($m.WeekOfManufacture), $($m.YearOfManufacture)" }
        $b = $basic | Where-Object { $_.InstanceName -eq $m.InstanceName } | Select-Object -First 1
        if ($b -and $b.MaxHorizontalImageSize) {
            $diag = [Math]::Sqrt([Math]::Pow($b.MaxHorizontalImageSize, 2) + [Math]::Pow($b.MaxVerticalImageSize, 2)) / 2.54
            KV 'Panel size' ('{0:N1}" ({1} x {2} cm)' -f $diag, $b.MaxHorizontalImageSize, $b.MaxVerticalImageSize)
        }
        $c = $conn | Where-Object { $_.InstanceName -eq $m.InstanceName } | Select-Object -First 1
        if ($c) {
            $vot = [int64]$c.VideoOutputTechnology
            if ($vot -eq 2147483648) { KV 'Connection' 'Internal panel' } else { KV 'Connection' $OutputTech[[int]$vot] }
        }
    }
}

function Probe-Storage {
    Sec 'STORAGE'
    $drives = @(Q Win32_DiskDrive)
    foreach ($pd in (Get-PhysicalDisk -ErrorAction SilentlyContinue | Sort-Object { [int]$_.DeviceId })) {
        Sub "Disk $($pd.DeviceId): $($pd.FriendlyName)"
        KV 'Model' $pd.Model
        KV 'Serial number' "$($pd.SerialNumber)".Trim(' ', '.')
        KV 'Firmware' $pd.FirmwareVersion
        KV 'Bus / media' "$($pd.BusType) / $($pd.MediaType)"
        KV 'Capacity' (Format-Bytes $pd.Size)
        KV 'Sector (logical / physical)' "$($pd.LogicalSectorSize) / $($pd.PhysicalSectorSize) bytes"
        if ($pd.HealthStatus -eq 'Healthy') { KV 'Health' 'Healthy' 'ok' } else { KV 'Health' "$($pd.HealthStatus) ($($pd.OperationalStatus))" 'bad' }
        $dk = Get-Disk -Number $pd.DeviceId -ErrorAction SilentlyContinue
        if ($dk) {
            $flags = @(); if ($dk.IsBoot) { $flags += 'boot' }; if ($dk.IsSystem) { $flags += 'system' }
            KV 'Partition style' ("$($dk.PartitionStyle)  " + ($flags -join ', '))
        }
        $dd = $drives | Where-Object { $_.Index -eq [int]$pd.DeviceId } | Select-Object -First 1
        if ($dd) {
            $parent = Get-DevProp $dd.PNPDeviceID 'DEVPKEY_Device_Parent'
            if ($parent -like 'PCI\*') {
                $ids = Get-PciIds $parent
                KV 'Controller' "$(Get-VendorName $ids.Ven)  (PCI $($ids.Ven):$($ids.Dev))"
                $link = Get-PcieLink $parent
                if ($link) {
                        if ($link.CurW -lt $link.MaxW) { KV 'PCIe link' ((Format-Link $link) + "  -> slot gives only x$($link.CurW) of x$($link.MaxW) lanes (lower max speed)") 'warn' }
                    elseif ($link.CurGen -lt $link.MaxGen) { KV 'PCIe link' ((Format-Link $link) + "  -> running below its PCIe generation") 'warn' }
                    else { KV 'PCIe link' (Format-Link $link) 'ok' }
                }
                KV 'Interrupt mode' (Get-MsiMode $parent)
            }
        }
        $rc = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
        if ($rc) {
            if ($rc.Temperature) { $st = ''; if ($rc.Temperature -ge 70) { $st = 'warn' }; KV 'Temperature (now / max)' "$($rc.Temperature)$($DEG)C / $($rc.TemperatureMax)$($DEG)C" $st }
            if ($null -ne $rc.Wear) { $st = 'ok'; if ($rc.Wear -ge 80) { $st = 'bad' } elseif ($rc.Wear -ge 50) { $st = 'warn' }; KV 'Wear (life used)' "$($rc.Wear)%" $st }
            if ($rc.PowerOnHours) { KV 'Power-on hours' ('{0:N0} h  (~{1:N1} years)' -f $rc.PowerOnHours, ($rc.PowerOnHours / 8760)) }
            if ($null -ne $rc.ReadErrorsTotal) { $st = 'ok'; if ($rc.ReadErrorsTotal + $rc.WriteErrorsTotal -gt 0) { $st = 'warn' }; KV 'Read / write errors' "$($rc.ReadErrorsTotal) / $($rc.WriteErrorsTotal)" $st }
            if ($rc.ReadLatencyMax) { KV 'Max latency (read / write)' "$($rc.ReadLatencyMax) / $($rc.WriteLatencyMax) ms" }
            if ($rc.StartStopCycleCount) { KV 'Power cycles' $rc.StartStopCycleCount }
        } elseif (-not $IsAdmin) { KV 'SMART / health counters' 'needs admin to read' 'dim' }
    }

    Sub 'Volumes'
    foreach ($v in (Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | Sort-Object DriveLetter)) {
        if (-not $v.Size) { continue }
        $used = $v.Size - $v.SizeRemaining
        $lbl = $v.FileSystemLabel; if (-not $lbl) { $lbl = $v.DriveType }
        Bar "$($v.DriveLetter):  $($v.FileSystem)" (100 * $used / $v.Size) ('{0} free of {1}  {2}' -f (Format-Bytes $v.SizeRemaining), (Format-Bytes $v.Size), $lbl)
    }
    $trim = (fsutil behavior query DisableDeleteNotify 2>$null) | Where-Object { $_ -match 'NTFS' } | Select-Object -First 1
    if ($trim -match '=\s*0') { KV 'TRIM (NTFS)' 'ENABLED' 'ok' } elseif ($trim -match '=\s*1') { KV 'TRIM (NTFS)' 'DISABLED' 'warn' }
}

function Probe-Pci {
    Sec 'PCI EXPRESS DEVICE MAP  (link / interrupts / BARs)'
    $devs = $script:PnpAll | Where-Object { $_.InstanceId -like 'PCI\*' } | Sort-Object Class, FriendlyName
    $n = 0
    foreach ($d in $devs) {
        $link = Get-PcieLink $d.InstanceId
        $bars = Get-Bars $d.InstanceId
        if (-not $link -and -not $bars.Count) { continue }
        $ids = Get-PciIds $d.InstanceId
        $parts = @()
        if ($link) { $parts += "Gen$($link.CurGen) x$($link.CurW) (max Gen$($link.MaxGen) x$($link.MaxW))" }
        $bt = @($bars | Select-Object -First 4 | ForEach-Object { Format-Size $_ })
        if ($ids.Ven -eq '10DE' -and $d.Class -eq 'Display' -and (Smi 'BAR1 Memory Usage/Total') -match '(\d+)') { $bt = @((Format-Size ([uint64]$Matches[1] * 1MB))) + $bt }
        if ($bt.Count) { $parts += 'BAR ' + ($bt -join '+') }
        $msi = Get-MsiMode $d.InstanceId; if ($msi -like 'MSI*') { $parts += 'MSI' } else { $parts += 'INTx' }
        $parts += "$($ids.Ven):$($ids.Dev)"
        $st = ''; if ($link -and $link.CurW -lt $link.MaxW -and $d.Class -ne 'System') { $st = 'caution' }
        $cls = $d.Class; if (-not $cls) { $cls = 'PCI' }
        KV "[$cls] $($d.FriendlyName)" ($parts -join '  |  ') $st
        $n++
    }
    Note "$n PCI functions listed. Bridges/root ports drop link speed at idle (ASPM) - that is normal."
}

function Probe-Network {
    Sec 'NETWORK'
    foreach ($na in (Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Sort-Object Status, Name)) {
        Sub "$($na.Name): $($na.InterfaceDescription)"
        if ($na.Status -eq 'Up') { KV 'Status' "UP  @ $($na.LinkSpeed)" 'ok' } else { KV 'Status' $na.Status 'dim' }
        KV 'MAC address' $na.MacAddress
        KV 'Media' $na.PhysicalMediaType
        KV 'Driver' "$($na.DriverProvider) $($na.DriverVersion)  ($($na.DriverDate))"
        if ($na.PnPDeviceID -like 'PCI\*') {
            $ids = Get-PciIds $na.PnPDeviceID
            KV 'Chip vendor' "$(Get-VendorName $ids.Ven)  (PCI $($ids.Ven):$($ids.Dev))"
            $l = Get-PcieLink $na.PnPDeviceID; if ($l) { KV 'PCIe link' (Format-Link $l) }
            KV 'Interrupt mode' (Get-MsiMode $na.PnPDeviceID)
        }
        if ($na.Status -eq 'Up') {
            $ip = Get-NetIPConfiguration -InterfaceIndex $na.ifIndex -ErrorAction SilentlyContinue
            if ($ip) {
                KV 'IPv4' (@($ip.IPv4Address | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }))
                KV 'Gateway' (@($ip.IPv4DefaultGateway | ForEach-Object { $_.NextHop }))
                KV 'DNS servers' (@($ip.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses }))
            }
        }
        $adv = @(Get-NetAdapterAdvancedProperty -Name $na.Name -ErrorAction SilentlyContinue | Sort-Object DisplayName)
        if ($adv.Count) {
            Sub "$($na.Name)  -  driver advanced settings"
            foreach ($a in $adv) { KV $a.DisplayName $a.DisplayValue }
        }
    }
    $wl = netsh wlan show interfaces 2>$null
    if ($wl -and ($wl -match 'State\s*:\s*connected')) {
        Sub 'Wi-Fi link'
        foreach ($key in 'Radio type', 'Band', 'Channel', 'Receive rate (Mbps)', 'Transmit rate (Mbps)', 'Signal', 'Authentication', 'Cipher') {
            $line = $wl | Where-Object { $_ -match "^\s*$([regex]::Escape($key))\s*:" } | Select-Object -First 1
            if ($line) { KV $key (($line -split ':', 2)[1]) }
        }
    }
}

function Probe-Peripherals {
    Sec 'AUDIO, INPUT & USB'
    Sub 'Audio devices'
    foreach ($s in (Q Win32_SoundDevice)) { KV $s.Name "$($s.Manufacturer)  [$($s.Status)]" }
    Sub 'Input devices (USB)'
    $usbVendors = @{ '046D' = 'Logitech'; '1532' = 'Razer'; '1038' = 'SteelSeries'; '31E3' = 'Wooting'; '3434' = 'Keychron'; '0951' = 'HyperX'
        '03F0' = 'HP / HyperX'; '1B1C' = 'Corsair'; '0B05' = 'ASUS'; '045E' = 'Microsoft'; '413C' = 'Dell'; '05AC' = 'Apple'; '2516' = 'Cooler Master'
        '1E7D' = 'ROCCAT'; '3367' = 'Endgame Gear'; '04D9' = 'Holtek (generic)'; '258A' = 'SinoWealth (generic)'; '1A2C' = 'China Resource (generic)' }
    $seen = @{}
    foreach ($d in ($script:PnpAll | Where-Object { $_.Class -in 'Mouse', 'Keyboard' } | Sort-Object Class)) {
        if ($d.InstanceId -notmatch 'VID_([0-9A-F]{4})&PID_([0-9A-F]{4})') { continue }
        $vid = $Matches[1].ToUpper(); $pidv = $Matches[2].ToUpper()
        $key = "$vid`:$pidv`:$($d.Class)"; if ($seen[$key]) { continue }; $seen[$key] = 1
        $parent = Get-DevProp $d.InstanceId 'DEVPKEY_Device_Parent'
        $prod = $null
        if ($parent) {
            $usb = $parent
            if ($usb -notlike 'USB\*') { $usb = Get-DevProp $usb 'DEVPKEY_Device_Parent' }
            if ($usb) { $prod = Get-DevProp $usb 'DEVPKEY_Device_BusReportedDeviceDesc' }
        }
        $vn = $usbVendors[$vid]; if (-not $vn) { $vn = "vendor $vid" }
        $name = $vn
        if ($prod -and $prod -like "$($vn.Split(' ')[0])*") { $name = $prod } elseif ($prod) { $name = "$vn $prod" }
        KV "[$($d.Class)] $name" "USB $vid`:$pidv"
    }
    Sub 'USB host controllers'
    foreach ($u in (Q Win32_USBController)) { KV $u.Name $u.Manufacturer }
    $bt = $script:PnpAll | Where-Object { $_.Class -eq 'Bluetooth' -and $_.FriendlyName -match 'Adapter|Radio|Wireless|Bluetooth\(R\)' } | Select-Object -First 1
    if ($bt) { Sub 'Bluetooth'; KV 'Radio' $bt.FriendlyName }
}

function Probe-OS {
    $os = Q Win32_OperatingSystem | Select-Object -First 1
    $cs = Q Win32_ComputerSystem | Select-Object -First 1
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    Sec 'OPERATING SYSTEM & KERNEL'
    KV 'Edition' $os.Caption
    KV 'Version' "$($cv.DisplayVersion)  (build $($cv.CurrentBuild).$($cv.UBR))"
    KV 'Architecture' $os.OSArchitecture
    KV 'Installed on' $os.InstallDate.ToString('yyyy-MM-dd')
    $up = (Get-Date) - $os.LastBootUpTime
    KV 'Uptime' ('{0}d {1}h {2}m  (boot {3})' -f $up.Days, $up.Hours, $up.Minutes, $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm'))
    KV 'Running processes' $os.NumberOfProcesses
    if ($Native) {
        $t = [NN8T.Sys]::TimerRes()
        KV 'Kernel timer resolution' ('{0:N3} ms now  (finest {1:N3} ms, coarsest {2:N3} ms)' -f ($t[2] / 10000), ($t[1] / 10000), ($t[0] / 10000))
    }
    $dg = Q Win32_DeviceGuard 'root\Microsoft\Windows\DeviceGuard' | Select-Object -First 1
    if ($dg) {
        KV 'Virtualization-based security' (@{ 0 = 'OFF'; 1 = 'enabled, not running'; 2 = 'RUNNING' }[[int]$dg.VirtualizationBasedSecurityStatus])
        if (@($dg.SecurityServicesRunning) -contains 2) { KV 'Memory integrity (HVCI)' 'ON  (more secure, can cost a few % FPS)' } else { KV 'Memory integrity (HVCI)' 'OFF' }
    }
    KV 'Hypervisor present' $cs.HypervisorPresent

    Sub 'Gaming-related state'
    $gm = (Get-ItemProperty 'HKCU:\Software\Microsoft\GameBar' -ErrorAction SilentlyContinue).AutoGameModeEnabled
    if ($gm -eq 0) { KV 'Windows Game Mode' 'OFF' 'warn' } else { KV 'Windows Game Mode' 'ON' 'ok' }
    $hags = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -ErrorAction SilentlyContinue).HwSchMode
    if ($hags -eq 2) { KV 'HW-accelerated GPU scheduling' 'ON' 'ok' } else { KV 'HW-accelerated GPU scheduling' 'OFF / default' }
    $pp = (powercfg /getactivescheme 2>$null | Out-String)
    if ($pp -match '\((.+)\)') { KV 'Active power plan' $Matches[1] }
    if (Test-Path "$env:ProgramData\GamingTweak\backup.json") { KV 'nn8t Tweak Tool' 'APPLIED' 'ok' } else { KV 'nn8t Tweak Tool' 'not applied' }
}

function Probe-Sensors {
    Sec 'SENSORS'
    $tz = @(Q Win32_PerfFormattedData_Counters_ThermalZoneInformation)
    foreach ($z in $tz) {
        $tc = if ($z.HighPrecisionTemperature) { $z.HighPrecisionTemperature / 10 - 273.15 } else { $z.Temperature - 273.15 }
        if ($tc -gt -50) { KV "ACPI zone $($z.Name)" ('{0:N1}{1}C' -f $tc, $DEG) }
    }
    if ($script:SmiMap) { KV 'GPU core' (Smi 'Temperature/GPU Current Temp') }
    foreach ($pd in (Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
        $rc = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
        if ($rc -and $rc.Temperature) { KV "Disk $($pd.DeviceId) ($($pd.FriendlyName))" "$($rc.Temperature)$($DEG)C" }
    }
    $bat = Q Win32_Battery | Select-Object -First 1
    if ($bat) {
        $ds = Q BatteryStaticData 'root\wmi' | Select-Object -First 1
        $fc = Q BatteryFullChargedCapacity 'root\wmi' | Select-Object -First 1
        KV 'Battery charge' "$($bat.EstimatedChargeRemaining)%"
        if ($ds.DesignedCapacity -and $fc.FullChargedCapacity) {
            $hp = 100 * $fc.FullChargedCapacity / $ds.DesignedCapacity
            $st = 'ok'; if ($hp -lt 70) { $st = 'warn' }
            KV 'Battery health' ('{0:N0}%  ({1} / {2} mWh)' -f $hp, $fc.FullChargedCapacity, $ds.DesignedCapacity) $st
        }
    }
    Note 'CPU core temperature / voltages / fan RPM are not exposed by Windows itself - they need a kernel sensor driver (e.g. HWiNFO).'
}

function Probe-Findings {
    $f = @(); $ctx = ''
    foreach ($it in @($Report)) {
        if ($it.T -eq 'sec') { $ctx = '' } elseif ($it.T -eq 'sub') { $ctx = $it.V }
        elseif ($it.T -eq 'kv' -and ($it.S -eq 'warn' -or $it.S -eq 'bad')) {
            $pre = ''; if ($ctx) { $pre = "[$ctx] " }
            $f += @{ V = "$pre$($it.K): $($it.V)"; S = $it.S }
        }
    }
    Sec "FINDINGS  ($($f.Count))"
    if (-not $f.Count) { Note 'No problems detected - this PC is set up correctly.' 'ok'; return }
    foreach ($i in $f) { Note $i.V $i.S }
}

# ================================================================== DEEP SCAN  -  common helpers
$UsbVendors = @{ '046D' = 'Logitech'; '1532' = 'Razer'; '1038' = 'SteelSeries'; '31E3' = 'Wooting'; '3434' = 'Keychron'; '0951' = 'HyperX'
    '03F0' = 'HP / HyperX'; '1B1C' = 'Corsair'; '0B05' = 'ASUS'; '045E' = 'Microsoft'; '413C' = 'Dell'; '05AC' = 'Apple'; '2516' = 'Cooler Master'
    '1E7D' = 'ROCCAT'; '3367' = 'Endgame Gear'; '04D9' = 'Holtek (generic)'; '258A' = 'SinoWealth (generic)'; '1A2C' = 'China Resource (generic)'
    '8087' = 'Intel'; '0BDA' = 'Realtek'; '0781' = 'SanDisk'; '0B95' = 'ASIX'; '2109' = 'VIA Labs'; '05E3' = 'Genesys Logic'; '1235' = 'Focusrite'
    '0D8C' = 'C-Media'; '1395' = 'EPOS / Sennheiser'; '1E71' = 'NZXT'; '0CF3' = 'Qualcomm Atheros'; '8086' = 'Intel'; '04E8' = 'Samsung'; '18D1' = 'Google' }

function Hex([byte[]]$b, [int]$max = 64) {
    if (-not $b -or -not $b.Length) { return '' }
    $n = [Math]::Min($b.Length, $max)
    $s = ($b[0..($n - 1)] | ForEach-Object { $_.ToString('X2') }) -join ' '
    if ($b.Length -gt $max) { $s += "  ... ($($b.Length) bytes)" }
    $s
}
function Format-Val($d) {
    if ($null -eq $d) { return '' }
    if ($d -is [byte[]]) { return Hex $d 40 }
    if ($d -is [array]) { return (@($d) | ForEach-Object { "$_" }) -join ' | ' }
    if ($d -is [datetime]) { return $d.ToString('yyyy-MM-dd HH:mm:ss') }
    if ($d -is [int] -or $d -is [uint32] -or $d -is [int64] -or $d -is [uint64] -or $d -is [uint16] -or $d -is [int16]) { return ('{0}  (0x{0:X})' -f $d) }
    "$d"
}
function Add-CimDump($obj) {
    if (-not $obj) { return }
    foreach ($p in ($obj.CimInstanceProperties | Sort-Object Name)) {
        if ($null -ne $p.Value -and "$($p.Value)" -ne '' -and $p.Value -isnot [CimInstance]) { KV $p.Name (Format-Val $p.Value) }
    }
}
function Add-RegDump([string]$Path, [int]$Depth = 0, [int]$MaxDepth = 1) {
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $k) { return }
    $pre = '  ' * $Depth
    foreach ($n in ($k.GetValueNames() | Sort-Object)) {
        $name = $n; if (-not $name) { $name = '(default)' }
        KVo "$pre$name" (Format-Val $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames'))
    }
    if ($Depth -lt $MaxDepth) {
        foreach ($sk in (Get-ChildItem -LiteralPath $Path -ErrorAction SilentlyContinue)) {
            KV "$pre[$($sk.PSChildName)]" 'subkey' 'dim'
            Add-RegDump $sk.PSPath ($Depth + 1) $MaxDepth
        }
    }
}
function Get-Signed32($n) { [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$n), 0) }

$DState = @{ 0 = '?'; 1 = 'D0'; 2 = 'D1'; 3 = 'D2'; 4 = 'D3' }
function Add-PowerData([byte[]]$p) {
    if (-not $p -or $p.Length -lt 56) { return }
    KV 'Current power state' $DState[[int][BitConverter]::ToUInt32($p, 4)]
    $cap = [BitConverter]::ToUInt32($p, 8); $c = @()
    $names = [ordered]@{ 0x1 = 'D0'; 0x2 = 'D1'; 0x4 = 'D2'; 0x8 = 'D3'; 0x10 = 'wake-from-D0'; 0x20 = 'wake-from-D1'; 0x40 = 'wake-from-D2'; 0x80 = 'wake-from-D3'; 0x100 = 'warm-eject' }
    foreach ($nm in $names.GetEnumerator()) { if ($cap -band $nm.Key) { $c += $nm.Value } }
    KV 'Power capabilities' ($c -join ', ')
    KV 'Wake latency D1 / D2 / D3' ('{0} / {1} / {2} (100us units)' -f [BitConverter]::ToUInt32($p, 12), [BitConverter]::ToUInt32($p, 16), [BitConverter]::ToUInt32($p, 20))
    $map = for ($s = 1; $s -le 6; $s++) { "S$($s - 1)->$($DState[[int][BitConverter]::ToUInt32($p, 24 + 4 * $s)])" }
    KV 'System -> device state map' ($map -join '  ')
    $dw = [BitConverter]::ToUInt32($p, 52); if ($dw) { KV 'Deepest wake state' "S$($dw - 1)" }
}

function Add-DriverFile([string]$Svc) {
    $sk = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Svc" -ErrorAction SilentlyContinue
    if (-not $sk) { return }
    KV 'Service name' $Svc
    KV 'Service display name' $sk.DisplayName
    KV 'Start type' (@{ 0 = 'Boot'; 1 = 'System'; 2 = 'Automatic'; 3 = 'Manual / on demand'; 4 = 'Disabled' }[[int]$sk.Start])
    KV 'Service type' (@{ 1 = 'Kernel driver'; 2 = 'File system driver'; 16 = 'Own process'; 32 = 'Shared process' }[[int]$sk.Type])
    $ip = "$($sk.ImagePath)"
    $path = $ip -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot -replace '^(?i)system32', "$env:SystemRoot\System32"
    if (-not $ip) { $path = "$env:SystemRoot\System32\drivers\$Svc.sys" }
    KV 'Binary' $path
    $fi = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    if (-not $fi) { return }
    $vi = $fi.VersionInfo
    KV 'File description' $vi.FileDescription
    KV 'Company' $vi.CompanyName
    KV 'File / product version' "$($vi.FileVersion)  /  $($vi.ProductVersion)"
    KV 'Original filename' $vi.OriginalFilename
    KV 'Size / modified' ('{0}  /  {1}' -f (Format-Bytes $fi.Length), $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
    KV 'SHA-256' (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
    if ($sig) {
        if ($sig.Status -eq 'Valid') { KV 'Digital signature' 'VALID' 'ok' } else { KV 'Digital signature' "$($sig.Status)" 'warn' }
        if ($sig.SignerCertificate) {
            KV 'Signed by' ($sig.SignerCertificate.Subject -replace '^CN=([^,]+).*$', '$1')
            KV 'Issued by' ($sig.SignerCertificate.Issuer -replace '^CN=([^,]+).*$', '$1')
            KV 'Certificate valid until' $sig.SignerCertificate.NotAfter.ToString('yyyy-MM-dd')
            KV 'Certificate thumbprint' $sig.SignerCertificate.Thumbprint
        }
        if ($sig.TimeStamperCertificate) { KV 'Timestamped by' ($sig.TimeStamperCertificate.Subject -replace '^CN=([^,]+).*$', '$1') }
    }
}

# Everything Windows knows about one device: properties, tree, power, resources, registry, driver binary
function Add-DeviceDNA([string]$Id, [string]$Title = 'Device') {
    $dev = Get-PnpDevice -InstanceId $Id -ErrorAction SilentlyContinue
    Sub "$Title  -  identity"
    KV 'Name' $dev.FriendlyName
    KV 'Class / class GUID' "$($dev.Class)  /  $($dev.ClassGuid)"
    KV 'Status' $dev.Status $(if ($dev.Status -eq 'OK') { 'ok' } else { 'warn' })
    KV 'Instance ID' $Id
    $props = @(Get-PnpDeviceProperty -InstanceId $Id -ErrorAction SilentlyContinue)
    $pm = @{}; foreach ($p in $props) { $pm[$p.KeyName] = $p.Data }
    KVo 'Location' $pm['DEVPKEY_Device_LocationInfo']
    KVo 'Location paths' $pm['DEVPKEY_Device_LocationPaths']
    KVo 'Hardware IDs' $pm['DEVPKEY_Device_HardwareIds']
    KVo 'Compatible IDs' $pm['DEVPKEY_Device_CompatibleIds']
    KVo 'Container ID' $pm['DEVPKEY_Device_ContainerId']
    KVo 'First installed' (Format-Val $pm['DEVPKEY_Device_FirstInstallDate'])
    KVo 'Last arrival' (Format-Val $pm['DEVPKEY_Device_LastArrivalDate'])
    if ($null -ne $pm['DEVPKEY_Device_ProblemCode'] -and $pm['DEVPKEY_Device_ProblemCode'] -ne 0) { KV 'Problem code' $pm['DEVPKEY_Device_ProblemCode'] 'bad' }

    Sub "$Title  -  driver"
    KVo 'Driver provider' $pm['DEVPKEY_Device_DriverProvider']
    KVo 'Driver version' $pm['DEVPKEY_Device_DriverVersion']
    KVo 'Driver date' (Format-Val $pm['DEVPKEY_Device_DriverDate'])
    KVo 'INF file / section' "$($pm['DEVPKEY_Device_DriverInfPath'])  /  $($pm['DEVPKEY_Device_DriverInfSection'])"
    KVo 'Driver rank' (Format-Val $pm['DEVPKEY_Device_DriverRank'])
    KVo 'Matching hardware ID' $pm['DEVPKEY_Device_MatchingDeviceId']
    if ($pm['DEVPKEY_Device_Service']) { Add-DriverFile $pm['DEVPKEY_Device_Service'] }
    $drv = $pm['DEVPKEY_Device_Driver']
    if ($drv) { Sub "$Title  -  driver registry (Class\$drv)"; Add-RegDump "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$drv" 0 0 }

    Sub "$Title  -  power management"
    Add-PowerData $pm['DEVPKEY_Device_PowerData']

    Sub "$Title  -  hardware resources"
    KV 'Interrupt mode' (Get-MsiMode $Id)
    $esc = $Id.Replace('\', '\\').Replace("'", "\'")
    $ent = Get-CimInstance Win32_PnPEntity -Filter "DeviceID='$esc'" -ErrorAction SilentlyContinue
    if ($ent) {
        $rows = @()
        foreach ($irq in (Get-CimAssociatedInstance -InputObject $ent -ResultClassName Win32_IRQResource -ErrorAction SilentlyContinue)) {
            $n = Get-Signed32 $irq.IRQNumber
            $rows += ,@('IRQ', ("$n  " + $(if ($n -lt 0) { '(MSI message interrupt)' } else { '(line interrupt)' })))
        }
        foreach ($m in (Get-CimAssociatedInstance -InputObject $ent -ResultClassName Win32_DeviceMemoryAddress -ErrorAction SilentlyContinue)) {
            $rows += ,@('Memory window (BAR)', ('0x{0:X} - 0x{1:X}  ({2})' -f [uint64]$m.StartingAddress, [uint64]$m.EndingAddress, (Format-Size ([uint64]$m.EndingAddress - [uint64]$m.StartingAddress + 1))))
        }
        foreach ($io in (Get-CimAssociatedInstance -InputObject $ent -ResultClassName Win32_PortResource -ErrorAction SilentlyContinue)) {
            $rows += ,@('I/O ports', ('0x{0:X} - 0x{1:X}' -f [uint64]$io.StartingAddress, [uint64]$io.EndingAddress))
        }
        $seenRes = @{}
        foreach ($rr in $rows) { $key = $rr[0] + $rr[1]; if (-not $seenRes[$key]) { $seenRes[$key] = 1; KV $rr[0] $rr[1] } }
        foreach ($dma in (Get-CimAssociatedInstance -InputObject $ent -ResultClassName Win32_DMAChannel -ErrorAction SilentlyContinue)) { KV 'DMA channel' $dma.DMAChannel }
    }
    if ($Id -like 'PCI\*') { $l = Get-PcieLink $Id; if ($l) { KV 'PCIe link' (Format-Link $l) } }

    if ($Id -like 'PCI\*') { Add-PciConfig $pm $Title }
    Sub "$Title  -  device tree"
    $cur = $Id; $lvl = 0
    while ($cur -and $lvl -lt 16) {
        $par = (Get-PnpDeviceProperty -InstanceId $cur -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue).Data
        if (-not $par) { break }
        $pn = (Get-PnpDevice -InstanceId $par -ErrorAction SilentlyContinue).FriendlyName
        $lvl++; KV ("parent $lvl") "$pn  [$par]"
        $cur = $par
    }
    foreach ($ch in @($pm['DEVPKEY_Device_Children'])) {
        if (-not $ch) { continue }
        $cn = (Get-PnpDevice -InstanceId $ch -ErrorAction SilentlyContinue).FriendlyName
        KV 'child' "$cn  [$ch]"
    }

    Sub "$Title  -  every device property ($($props.Count))"
    foreach ($p in ($props | Sort-Object KeyName)) {
        $k = $p.KeyName -replace '^DEVPKEY_', ''
        KVo $k (Format-Val $p.Data)
    }

    Sub "$Title  -  registry (Enum key)"
    Add-RegDump "HKLM:\SYSTEM\CurrentControlSet\Enum\$Id" 0 2
}

# ---------------------------------------------------------------- PCI config space (as decoded by Windows, values per pciprop.h)
$PciClass = @{ 0 = 'unclassified'; 1 = 'mass storage'; 2 = 'network'; 3 = 'display'; 4 = 'multimedia'; 5 = 'memory'; 6 = 'bridge'; 7 = 'communication'
    8 = 'system peripheral'; 9 = 'input'; 10 = 'docking'; 11 = 'processor'; 12 = 'serial bus'; 13 = 'wireless'; 14 = 'intelligent I/O'; 15 = 'satellite'
    16 = 'encryption'; 17 = 'signal processing'; 18 = 'processing accelerator'; 19 = 'non-essential instrumentation'; 255 = 'vendor specific' }
$PciSub = @{ '0100' = 'SCSI'; '0101' = 'IDE'; '0104' = 'RAID'; '0106' = 'SATA'; '0107' = 'SAS'; '0108' = 'non-volatile memory'; '0200' = 'Ethernet'; '0280' = 'other network'
    '0300' = 'VGA-compatible'; '0302' = '3D controller'; '0380' = 'other display'; '0401' = 'audio'; '0403' = 'HD Audio'; '0480' = 'other multimedia'
    '0500' = 'RAM'; '0580' = 'other memory'; '0600' = 'host bridge'; '0601' = 'ISA / LPC bridge'; '0604' = 'PCI-to-PCI bridge'; '0680' = 'other bridge'
    '0700' = 'serial'; '0780' = 'other communication (e.g. Intel ME)'; '0805' = 'SD host'; '0880' = 'other system peripheral'; '0C03' = 'USB'; '0C05' = 'SMBus'
    '0C80' = 'other serial bus'; '0D11' = 'Bluetooth'; '0D80' = 'other wireless (Wi-Fi)'; '1180' = 'other signal processing (thermal / telemetry)'; '1200' = 'accelerator' }
$PciProgIf = @{ '010601' = 'AHCI'; '010802' = 'NVMe'; '0C0300' = 'UHCI'; '0C0310' = 'OHCI'; '0C0320' = 'EHCI (USB 2.0)'; '0C0330' = 'xHCI (USB 3.x)'; '0C0340' = 'USB4'; '030000' = 'VGA'; '060400' = 'normal decode' }
$PciDevTypes = @('conventional PCI device', 'PCI-X device', 'PCIe endpoint', 'PCIe legacy endpoint', 'PCIe root-complex integrated endpoint', 'PCIe device treated as PCI',
    'PCI bridge', 'PCI-X bridge', 'PCIe root port', 'PCIe switch upstream port', 'PCIe switch downstream port', 'PCIe-to-PCI-X bridge', 'PCI-X-to-PCIe bridge', 'PCIe bridge treated as PCI', 'PCIe event collector')
$AerUnc = @{ 4 = 'data link protocol'; 5 = 'surprise down'; 12 = 'poisoned TLP'; 13 = 'flow control protocol'; 14 = 'completion timeout'; 15 = 'completer abort'
    16 = 'unexpected completion'; 17 = 'receiver overflow'; 18 = 'malformed TLP'; 19 = 'ECRC'; 20 = 'unsupported request'; 21 = 'ACS violation'
    22 = 'uncorrectable internal'; 23 = 'MC blocked TLP'; 24 = 'AtomicOp egress blocked'; 25 = 'TLP prefix blocked'; 26 = 'poisoned TLP egress blocked' }
$AerCor = @{ 0 = 'receiver error'; 6 = 'bad TLP'; 7 = 'bad DLLP'; 8 = 'replay number rollover'; 12 = 'replay timer timeout'; 13 = 'advisory non-fatal'; 14 = 'corrected internal'; 15 = 'header log overflow' }

function Add-PciConfig($pm, [string]$Title) {
    $p = @{}
    foreach ($k in @($pm.Keys)) { if ($k -like 'DEVPKEY_PciDevice_*') { $p[$k.Substring(18)] = $pm[$k] } }
    if ($null -eq $p['BaseClass']) { return }
    Sub "$Title  -  PCI config space (decoded registers)"
    $bc = [int]$p['BaseClass']; $sc = [int]$p['SubClass']; $pi = [int]$p['ProgIf']
    $cc = '{0:X2}{1:X2}{2:X2}' -f $bc, $sc, $pi
    $cname = @($PciClass[$bc], $PciSub[$cc.Substring(0, 4)], $PciProgIf[$cc]) | Where-Object { $_ }
    KV 'Class code' ('0x{0}  =  {1}' -f $cc, ($cname -join ' / '))
    if ($null -ne $p['DeviceType']) { $dt = [int]$p['DeviceType']; KV 'Device / port type' $(if ($dt -lt $PciDevTypes.Count) { $PciDevTypes[$dt] } else { "type $dt" }) }
    if ($null -ne $p['ExpressSpecVersion']) { KV 'PCIe capability structure' (@{ 1 = 'version 1 (PCIe 1.0)'; 2 = 'version 2 (PCIe 2.0 and newer)' }[[int]$p['ExpressSpecVersion']]) }

    if ($null -ne $p['CurrentLinkSpeed']) {
        $cs = [int]$p['CurrentLinkSpeed']; $ms = [int]$p['MaxLinkSpeed']; $cw = [int]$p['CurrentLinkWidth']; $mw = [int]$p['MaxLinkWidth']
        KV 'Link speed  now / max' ('Gen{0} {1}  /  Gen{2} {3}' -f $cs, $GT[$cs], $ms, $GT[$ms]) $(if ($cs -lt $ms) { 'caution' } else { 'ok' })
        KV 'Link width  now / max' ('x{0}  /  x{1}' -f $cw, $mw) $(if ($cw -lt $mw) { 'warn' } else { 'ok' })
        $perLane = @{ 1 = 0.25; 2 = 0.5; 3 = 0.985; 4 = 1.969; 5 = 3.938; 6 = 7.563 }
        if ($perLane[$cs]) { KV 'Usable bandwidth now / max' ('{0:N2} GB/s  /  {1:N2} GB/s per direction' -f ($perLane[$cs] * $cw), ($perLane[$ms] * $mw)) }
    }
    if ($null -ne $p['MaxPayloadSize']) { KV 'Max payload  supported / programmed' ('{0} / {1} bytes' -f (128 * [Math]::Pow(2, [int]$p['MaxPayloadSize'])), (128 * [Math]::Pow(2, [int]$p['CurrentPayloadSize']))) }
    if ($null -ne $p['MaxReadRequestSize']) { KV 'Max read request size' ('{0} bytes' -f (128 * [Math]::Pow(2, [int]$p['MaxReadRequestSize']))) }

    if ($null -ne $p['InterruptSupport']) {
        KV 'Interrupt types supported' (Get-Bits ([int]$p['InterruptSupport']) @{ 0 = 'line-based (INTx)'; 1 = 'MSI'; 2 = 'MSI-X' })
        KVo 'Max interrupt messages' $p['InterruptMessageMaximum']
    }
    if ($null -ne $p['BarTypes']) {
        $bt = [uint32]$p['BarTypes']
        KV 'BAR inventory' ('{0} I/O, {1} memory (non-prefetchable), {2} 32-bit prefetchable, {3} 64-bit prefetchable   [raw 0x{4:X8}]' -f ($bt -band 0xFF), (($bt -shr 8) -band 0xFF), (($bt -shr 16) -band 0xFF), (($bt -shr 24) -band 0xFF), $bt)
    }

    if ($null -ne $p['AERCapabilityPresent']) {
        KV 'Advanced Error Reporting (AER)' $(if ($p['AERCapabilityPresent']) { 'capability present' } else { 'not implemented' })
        if ($p['FirmwareErrorHandling']) { KV 'Error handling' 'firmware-first (BIOS handles errors before Windows)' }
    }
    if ($null -ne $p['Error_Reporting']) { KV 'Errors reported to the OS' (Get-Bits ([int]$p['Error_Reporting']) @{ 0 = 'correctable'; 1 = 'non-fatal'; 2 = 'fatal'; 3 = 'unsupported request' }) }
    if ($null -ne $p['RootError_Reporting']) { KV 'Root port error interrupts' (Get-Bits ([int]$p['RootError_Reporting']) @{ 0 = 'correctable'; 1 = 'non-fatal'; 2 = 'fatal'; 3 = 'PME' }) }
    if ($null -ne $p['Uncorrectable_Error_Severity']) {
        $sev = [uint32]$p['Uncorrectable_Error_Severity']
        $fatal = Get-Bits $sev $AerUnc
        KV 'Uncorrectable errors treated as FATAL' $fatal
        KV 'Uncorrectable severity register' ('0x{0:X8}' -f $sev)
    }
    if ($null -ne $p['Uncorrectable_Error_Mask']) { $um = [uint32]$p['Uncorrectable_Error_Mask']; KV 'Uncorrectable errors masked (hidden)' $(if ($um) { Get-Bits $um $AerUnc } else { 'none - all are reported' }) }
    if ($null -ne $p['Correctable_Error_Mask']) { $cm = [uint32]$p['Correctable_Error_Mask']; KV 'Correctable errors masked (hidden)' $(if ($cm) { Get-Bits $cm $AerCor } else { 'none - all are reported' }) }
    if ($null -ne $p['ECRC_Errors']) { $ec = [uint32]$p['ECRC_Errors']; KV 'ECRC (end-to-end CRC)' $(if ($ec) { Get-Bits $ec @{ 5 = 'generation capable'; 6 = 'generation ON'; 7 = 'checking capable'; 8 = 'checking ON' } } else { 'not used' }) }

    if ($null -ne $p['AcsSupport']) { KV 'ACS (access control services)' (@{ 0 = 'present'; 1 = 'not needed'; 2 = 'missing' }[[int]$p['AcsSupport']]) }
    if ($null -ne $p['AcsCompatibleUpHierarchy']) { KV 'ACS up to the root port' (@{ 0 = 'not supported'; 1 = 'OK (single-function device)'; 2 = 'OK (no peer-to-peer)'; 3 = 'supported'; 4 = 'enhanced' }[[int]$p['AcsCompatibleUpHierarchy']]) }
    if ($p['AcsCapabilityRegister']) { KV 'ACS capability register' ('0x{0:X4}  {1}' -f [int]$p['AcsCapabilityRegister'], (Get-Bits ([int]$p['AcsCapabilityRegister']) @{ 0 = 'source validation'; 1 = 'translation blocking'; 2 = 'P2P request redirect'; 3 = 'P2P completion redirect'; 4 = 'upstream forwarding'; 5 = 'P2P egress control'; 6 = 'direct translated P2P' })) }
    if ($null -ne $p['SriovSupport']) { KV 'SR-IOV' (@{ 0 = 'supported and usable'; 1 = 'blocked: ACS missing'; 2 = 'blocked: no PF driver'; 3 = 'blocked: no bus numbers'; 4 = 'blocked: no VF BAR space' }[[int]$p['SriovSupport']]) }
    $caps = @()
    foreach ($nm in 'AriSupport', 'AtsSupport', 'AtomicsSupported') { if ($null -ne $p[$nm]) { $caps += ('{0} {1}' -f @{ AriSupport = 'ARI'; AtsSupport = 'ATS'; AtomicsSupported = 'AtomicOps' }[$nm], $(if ($p[$nm]) { 'yes' } else { 'no' })) } }
    if ($caps.Count) { KV 'ARI / ATS / AtomicOps' ($caps -join ', ') }
    if ($null -ne $p['RequiresReservedMemoryRegion']) { KV 'Needs IOMMU reserved region' $(if ($p['RequiresReservedMemoryRegion']) { 'yes' } else { 'no' }) }

    if ($null -ne $p['S0WakeupSupported']) { KV 'Can wake itself while PC is on (runtime PME)' $(if ($p['S0WakeupSupported']) { 'yes' } else { 'no' }) }
    if ($null -ne $p['D3ColdSupport']) { KV 'D3cold support (raw)' ('0x{0:X}' -f [uint32]$p['D3ColdSupport']) }
    if ($null -ne $p['SupportedLinkSubState']) { KV 'ASPM / L1 sub-states (raw)' ('0x{0:X}' -f [uint32]$p['SupportedLinkSubState']) }
    if ($null -ne $p['OnPostPath']) { KV 'On boot (POST) path' $(if ($p['OnPostPath']) { 'yes - firmware uses it while booting' } else { 'no' }) }
    if ($p['SerialNumber']) { KV 'Device serial number (DSN capability)' ('{0:X16}' -f [uint64]$p['SerialNumber']) 'ok' }
    if ($p['ParentSerialNumber']) { KV 'Parent serial number' ('{0:X16}' -f [uint64]$p['ParentSerialNumber']) }
    KVo 'Firmware slot label' "$($p['Label_String']) $(if ($p['Label_Id']) { "(id $($p['Label_Id']))" })"
    if ($p['IsTunneledDevice']) { KV 'Tunneled over USB4 / Thunderbolt' 'yes' 'caution' }
    KVo 'USB4 host router' $p['UsbHostRouterName']
    if ($p['VirtualChannelControlRegisters']) { KV 'Virtual channel control registers' ((@($p['VirtualChannelControlRegisters']) | ForEach-Object { '0x{0:X8}' -f [uint32]$_ }) -join ' ') }
    Note 'raw config-space hex (all 256 / 4096 bytes) is not readable from a normal program on Windows - only a kernel-mode driver can read it'
}
# ---------------------------------------------------------------- SMBIOS
function Get-Smbios {
    if ($script:Smb) { return $script:Smb }
    $list = New-Object System.Collections.Generic.List[object]
    if (-not $Native) { return $list }
    $raw = [NN8T.Sys]::FirmwareTable('RSMB', 0)
    if ($raw.Length -lt 8) { return $list }
    $script:SmbVer = "$($raw[1]).$($raw[2])"
    $end = [Math]::Min($raw.Length, 8 + [BitConverter]::ToUInt32($raw, 4)); $o = 8
    while ($o + 4 -le $end) {
        $t = [int]$raw[$o]; $l = [int]$raw[$o + 1]
        if ($l -lt 4 -or $o + $l -gt $end) { break }
        $d = New-Object byte[] $l; [Array]::Copy($raw, $o, $d, 0, $l)
        $strs = New-Object System.Collections.Generic.List[string]
        $s = $o + $l
        if ($s + 1 -lt $end -and $raw[$s] -eq 0 -and $raw[$s + 1] -eq 0) { $next = $s + 2 }
        else {
            while ($s -lt $end) {
                $z = [Array]::IndexOf($raw, [byte]0, $s); if ($z -lt 0) { $z = $end }
                $strs.Add([Text.Encoding]::ASCII.GetString($raw, $s, $z - $s).Trim()); $s = $z + 1
                if ($s -ge $end -or $raw[$s] -eq 0) { break }
            }
            $next = $s + 1
        }
        $list.Add([pscustomobject]@{ Type = $t; Handle = [BitConverter]::ToUInt16($raw, $o + 2); D = $d; S = $strs.ToArray() })
        if ($t -eq 127) { break }
        $o = $next
    }
    $script:Smb = $list
    $list
}
function SB($r, [int]$o) { if ($o -lt $r.D.Length) { [int]$r.D[$o] } }
function SW($r, [int]$o) { if ($o + 1 -lt $r.D.Length) { [int][BitConverter]::ToUInt16($r.D, $o) } }
function SD($r, [int]$o) { if ($o + 3 -lt $r.D.Length) { [uint32][BitConverter]::ToUInt32($r.D, $o) } }
function SQ($r, [int]$o) { if ($o + 7 -lt $r.D.Length) { [uint64][BitConverter]::ToUInt64($r.D, $o) } }
function SS($r, [int]$o) { $i = SB $r $o; if ($i -and $i -le $r.S.Count) { $r.S[$i - 1] } }
function Get-Bits([uint64]$v, [hashtable]$names) { @($names.Keys | Sort-Object | Where-Object { $v -band [uint64]([Math]::Pow(2, $_)) } | ForEach-Object { $names[$_] }) -join ', ' }

$SmbStatus = @{ 1 = 'Other'; 2 = 'Unknown'; 3 = 'Safe'; 4 = 'Warning'; 5 = 'Critical'; 6 = 'Non-recoverable' }
$SmbAssoc = @{ 1 = 'other'; 2 = 'unknown'; 3 = 'direct-mapped'; 4 = '2-way'; 5 = '4-way'; 6 = 'fully associative'; 7 = '8-way'; 8 = '16-way'; 9 = '12-way'; 10 = '24-way'; 11 = '32-way'; 12 = '48-way'; 13 = '64-way'; 14 = '20-way' }
$SmbSlotWidth = @{ 1 = 'other'; 2 = 'unknown'; 8 = 'x1'; 9 = 'x2'; 10 = 'x4'; 11 = 'x8'; 12 = 'x12'; 13 = 'x16'; 14 = 'x32' }
function Get-SlotType([int]$t) {
    switch ($t) {
        0x15 { 'M.2 Socket 1-DP (Key A)' } 0x16 { 'M.2 Socket 1-SD (Key E)' } 0x17 { 'M.2 Socket 2 (Key B)' } 0x18 { 'M.2 Socket 3 (Key M)' }
        0xA5 { 'PCI Express' } { $_ -ge 0xA6 -and $_ -le 0xAA } { 'PCIe ' + @('x1', 'x2', 'x4', 'x8', 'x16')[$t - 0xA6] }
        0xAB { 'PCIe Gen2' } { $_ -ge 0xAC -and $_ -le 0xB0 } { 'PCIe Gen2 ' + @('x1', 'x2', 'x4', 'x8', 'x16')[$t - 0xAC] }
        0xB1 { 'PCIe Gen3' } { $_ -ge 0xB2 -and $_ -le 0xB6 } { 'PCIe Gen3 ' + @('x1', 'x2', 'x4', 'x8', 'x16')[$t - 0xB2] }
        0xB8 { 'PCIe Gen4' } { $_ -ge 0xB9 -and $_ -le 0xBD } { 'PCIe Gen4 ' + @('x1', 'x2', 'x4', 'x8', 'x16')[$t - 0xB9] }
        0xBE { 'PCIe Gen5' } { $_ -ge 0xBF -and $_ -le 0xC3 } { 'PCIe Gen5 ' + @('x1', 'x2', 'x4', 'x8', 'x16')[$t - 0xBF] }
        0xC4 { 'PCIe Gen6' }
        default { 'type 0x{0:X2}' -f $t }
    }
}
$JepRam = @{ '0:98' = 'Kingston'; '0:CE' = 'Samsung'; '0:AD' = 'SK hynix'; '0:2C' = 'Micron'; '2:9E' = 'Corsair'; '4:CD' = 'G.Skill'; '4:CB' = 'ADATA'
    '4:EF' = 'Team Group'; '5:9B' = 'Crucial'; '1:94' = 'Mushkin'; '2:16' = 'Patriot'; '0:B3' = 'IDT/Renesas'; '0:4A' = 'Montage'; '4:43' = 'Rambus'; '0:9B'= 'Crucial'; '1:98' = 'Kingston' }
function Get-Jep($w) {
    if ($null -eq $w -or $w -eq 0) { return $null }
    $bank = ($w -band 0x7F); $code = ($w -shr 8) -band 0xFF
    $k = '{0}:{1:X2}' -f $bank, $code; $n = $JepRam[$k]
    $txt = 'JEP106 bank {0}, code 0x{1:X2}' -f ($bank + 1), $code
    if ($n) { "$n  ($txt)" } else { $txt }
}

# ================================================================== DEEP SCANS PER PART
function Deep-CPU {
    $c = Q Win32_Processor | Select-Object -First 1
    Sec "DEEP SCAN  //  CPU  //  $("$($c.Name)".Trim())"

    Sub 'CPUID leaf 1 (decoded signature)'
    if ($c.ProcessorId -and $c.ProcessorId.Length -ge 16) {
        $eax = [Convert]::ToUInt32($c.ProcessorId.Substring(8), 16); $edx = [Convert]::ToUInt32($c.ProcessorId.Substring(0, 8), 16)
        $step = $eax -band 0xF; $mod = ($eax -shr 4) -band 0xF; $fam = ($eax -shr 8) -band 0xF; $typ = ($eax -shr 12) -band 3
        $emod = ($eax -shr 16) -band 0xF; $efam = ($eax -shr 20) -band 0xFF
        $dfam = $fam; if ($fam -eq 15) { $dfam = $fam + $efam }
        $dmod = $mod; if ($fam -eq 6 -or $fam -eq 15) { $dmod = ($emod -shl 4) + $mod }
        KV 'Raw signature (EAX)' ('0x{0:X8}' -f $eax)
        KV 'Display family' ('{0} (0x{0:X})  = base {1} + ext {2}' -f $dfam, $fam, $efam)
        KV 'Display model' ('{0} (0x{0:X2})  = ext {1} << 4 + base {2}' -f $dmod, $emod, $mod)
        KV 'Stepping' $step
        KV 'Processor type' (@{ 0 = 'Original OEM'; 1 = 'OverDrive'; 2 = 'Dual processor'; 3 = 'reserved' }[[int]$typ])
        $code = $null
        if ($c.Manufacturer -match 'Intel' -and $dfam -eq 6) {
            $code = @{ 0x97 = 'Alder Lake-S'; 0x9A = 'Alder Lake-P'; 0xB7 = 'Raptor Lake-S'; 0xBA = 'Raptor Lake-P'; 0xBF = 'Raptor Lake-S (Alder die)'
                0xAA = 'Meteor Lake'; 0xC5 = 'Arrow Lake-H'; 0xC6 = 'Arrow Lake-S'; 0xBD = 'Lunar Lake'; 0xA5 = 'Comet Lake'; 0xA7 = 'Rocket Lake'
                0x9E = 'Coffee / Kaby Lake (desktop)'; 0x8E = 'Kaby / Whiskey / Amber Lake (mobile)'; 0x5E = 'Skylake-S'; 0x8C = 'Tiger Lake'
                0x7E = 'Ice Lake'; 0x55 = 'Skylake-X / Cascade Lake'; 0x3C = 'Haswell'; 0x3F = 'Haswell-E'; 0x9C = 'Jasper Lake'; 0xBE = 'Alder Lake-N' }[[int]$dmod]
            $die = @{ '97-2' = 'C0 stepping - 8P+8E die'; '97-5' = 'H0 stepping - 6P+0E die'; 'B7-1' = 'B0 stepping - Raptor Lake 8P+16E die'
                'BF-2' = 'C0 stepping - Alder Lake 8P+8E die'; 'BF-5' = 'H0 stepping - Alder Lake 6P+0E die' }[('{0:X2}-{1}' -f $dmod, $step)]
            if ($die) { KV 'Silicon die' $die 'ok' }
        } elseif ($c.Manufacturer -match 'AMD') {
            $code = @{ 0x17 = 'Zen / Zen+ / Zen 2'; 0x19 = 'Zen 3 / Zen 4'; 0x1A = 'Zen 5' }[[int]$dfam]
        }
        KVo 'Microarchitecture' $code
        $fl = @{ 0 = 'FPU'; 1 = 'VME'; 2 = 'DE'; 3 = 'PSE'; 4 = 'TSC'; 5 = 'MSR'; 6 = 'PAE'; 7 = 'MCE'; 8 = 'CX8'; 9 = 'APIC'; 11 = 'SEP'; 12 = 'MTRR'; 13 = 'PGE'
            14 = 'MCA'; 15 = 'CMOV'; 16 = 'PAT'; 17 = 'PSE-36'; 19 = 'CLFSH'; 21 = 'DS'; 22 = 'ACPI'; 23 = 'MMX'; 24 = 'FXSR'; 25 = 'SSE'; 26 = 'SSE2'; 27 = 'SS'; 28 = 'HTT'; 29 = 'TM'; 31 = 'PBE' }
        KV 'Feature flags (EDX)' (Get-Bits $edx $fl)
    }

    if ($Native) {
        Sub 'Windows processor features (IsProcessorFeaturePresent)'
        $pf = [ordered]@{ 2 = 'CMPXCHG8B'; 3 = 'MMX'; 6 = 'SSE'; 7 = '3DNow!'; 8 = 'RDTSC'; 9 = 'PAE'; 10 = 'SSE2'; 12 = 'NX / DEP'; 13 = 'SSE3'; 14 = 'CMPXCHG16B'
            15 = 'CMP8XCHG16'; 17 = 'XSAVE'; 20 = 'SLAT (EPT/NPT)'; 21 = 'Virtualization enabled in firmware'; 22 = 'RD/WR FS/GS base'; 23 = '__fastfail'
            28 = 'RDRAND'; 32 = 'RDTSCP'; 33 = 'RDPID'; 36 = 'SSSE3'; 37 = 'SSE4.1'; 38 = 'SSE4.2'; 39 = 'AVX'; 40 = 'AVX2'; 41 = 'AVX-512F' }
        foreach ($pfe in $pf.GetEnumerator()) {
            if ([NN8T.Sys]::IsProcessorFeaturePresent([uint32]$pfe.Key)) { KV $pfe.Value 'YES' 'ok' } else { KV $pfe.Value 'no' 'dim' }
        }

        Sub 'Cache hierarchy (exact, from the kernel)'
        $b = [NN8T.Sys]::LpInfo(2); $o = 0; $caches = @()
        while ($o + 48 -le $b.Length) {
            $sz = [BitConverter]::ToInt32($b, $o + 4); if ($sz -le 0) { break }
            $mask = [BitConverter]::ToUInt64($b, $o + 40); $lps = @()
            for ($i = 0; $i -lt 64; $i++) { if ($mask -band [uint64]([Math]::Pow(2, $i))) { $lps += $i } }
            $caches += [pscustomobject]@{ Level = $b[$o + 8]; Assoc = $b[$o + 9]; Line = [BitConverter]::ToUInt16($b, $o + 10)
                Size = [BitConverter]::ToUInt32($b, $o + 12); Type = @('Unified', 'Instruction', 'Data', 'Trace')[[BitConverter]::ToInt32($b, $o + 16)]; LPs = $lps }
            $o += $sz
        }
        $sets = @(Get-CpuSetList)
        foreach ($g in ($caches | Group-Object { "L$($_.Level) $($_.Type)|$($_.Size)|$($_.Assoc)|$($_.LPs.Count)" } | Sort-Object Name)) {
            $f = $g.Group[0]
            $kind = ''
            $eff = @($sets | Where-Object { $_.LP -eq $f.LPs[0] } | ForEach-Object { $_.Eff })
            $maxEff = ($sets | Measure-Object Eff -Maximum).Maximum
            if ($sets.Count -and ($sets | Group-Object Eff).Count -gt 1 -and $eff.Count -and $f.LPs.Count -lt $sets.Count) { $kind = if ($eff[0] -eq $maxEff) { '  [P-core]' } else { '  [E-core]' } }
            $assoc = if ($f.Assoc -eq 255) { 'fully assoc.' } else { "$($f.Assoc)-way" }
            KV "L$($f.Level) $($f.Type)" ('{0}, {1}, {2}-byte lines  x{3} instance(s), each shared by {4} thread(s){5}' -f (Format-Size ([uint64]$f.Size)), $assoc, $f.Line, $g.Count, $f.LPs.Count, $kind)
        }

        Sub 'Every logical processor (CPU sets)'
        foreach ($s in $sets) {
            $flags = @(); if ($s.Flags -band 1) { $flags += 'parked' }; if ($s.Flags -band 2) { $flags += 'allocated' }; if ($s.Flags -band 8) { $flags += 'realtime' }
            KV ('CPU {0}' -f $s.LP) ('core {0}, L3 group {1}, NUMA {2}, efficiency class {3}, scheduling class {4}  {5}' -f $s.Core, $s.LLC, $s.Numa, $s.Eff, $s.Sched, ($flags -join ' '))
        }
    }

    Sub 'Microcode per thread (registry)'
    $revs = @{}
    foreach ($k in (Get-ChildItem 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor' -ErrorAction SilentlyContinue)) {
        $ur = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).'Update Revision'
        $r2 = $null
        if ($ur -is [byte[]] -and $ur.Length -ge 8) { $r2 = [BitConverter]::ToUInt32($ur, 4); if ($r2 -eq 0) { $r2 = [BitConverter]::ToUInt32($ur, 0) } }
        elseif ($ur -is [byte[]] -and $ur.Length -ge 4) { $r2 = [BitConverter]::ToUInt32($ur, 0) }
        if ($null -ne $r2) { $revs['0x{0:X}' -f $r2] += 1 } else { $revs['(not reported)'] += 1 }
    }
    foreach ($k in $revs.Keys) { KV "Revision $k" "$($revs[$k]) thread(s)" $(if ($revs.Count -eq 1) { 'ok' } else { 'warn' }) }
    Sub 'Registry: CentralProcessor\0 (all values)'
    Add-RegDump 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' 0 0

    Add-SmbiosCpu
    Sub 'WMI Win32_Processor (every property)'
    Add-CimDump $c
}

function Get-CpuSetList {
    if (-not $Native) { return @() }
    $b = [NN8T.Sys]::CpuSets(); $o = 0
    while ($o + 24 -le $b.Length) {
        $size = [BitConverter]::ToInt32($b, $o); if ($size -le 0) { break }
        [pscustomobject]@{ LP = [int]$b[$o + 14]; Core = [int]$b[$o + 15]; LLC = [int]$b[$o + 16]; Numa = [int]$b[$o + 17]; Eff = [int]$b[$o + 18]; Flags = [int]$b[$o + 19]; Sched = [int]$b[$o + 20] }
        $o += $size
    }
}

function Add-SmbiosCpu {
    foreach ($r in (Get-Smbios | Where-Object { $_.Type -eq 4 })) {
        Sub "SMBIOS type 4  -  processor record (handle 0x$('{0:X4}' -f $r.Handle))"
        KVo 'Socket designation' (SS $r 4)
        KVo 'Manufacturer' (SS $r 7)
        KVo 'Version string' (SS $r 0x10)
        KV 'Processor ID (CPUID 1)' ('0x{0:X16}' -f (SQ $r 8))
        $v = SB $r 0x11; if ($v -band 0x80) { KV 'Voltage' ('{0:N1} V' -f (($v -band 0x7F) / 10)) }
        KVo 'External clock' "$(SW $r 0x12) MHz"
        KVo 'Max speed (firmware)' "$(SW $r 0x14) MHz"
        KVo 'Current speed (at boot)' "$(SW $r 0x16) MHz"
        $st = SB $r 0x18; KV 'Socket populated / status' ("$([bool]($st -band 0x40))  /  " + @('unknown', 'enabled', 'disabled by user', 'disabled by BIOS (POST error)', 'idle', '?', '?', 'other')[$st -band 7])
        $up = SB $r 0x19; KVo 'Upgrade / socket code' ('0x{0:X2}' -f $up)
        $cc = SB $r 0x23; if ($cc -eq 255) { $cc = SW $r 0x2A }
        $ce = SB $r 0x24; if ($ce -eq 255) { $ce = SW $r 0x2C }
        $tc = SB $r 0x25; if ($tc -eq 255) { $tc = SW $r 0x2E }
        KVo 'Cores / enabled / threads' "$cc / $ce / $tc"
        $ch = SW $r 0x26
        if ($null -ne $ch) { KV 'Characteristics' (Get-Bits $ch @{ 2 = '64-bit'; 3 = 'multi-core'; 4 = 'hardware threads'; 5 = 'execute protection'; 6 = 'enhanced virtualization'; 7 = 'power/performance control'; 8 = '128-bit'; 9 = 'Arm64 SoC ID' }) }
        KVo 'Serial / asset / part' ("$(SS $r 0x20) / $(SS $r 0x21) / $(SS $r 0x22)")
    }
    foreach ($r in (Get-Smbios | Where-Object { $_.Type -eq 7 })) {
        $cfg = SW $r 5; $lvl = ($cfg -band 7) + 1
        $size = SW $r 9; $kb = if ($size -band 0x8000) { ($size -band 0x7FFF) * 64 } else { $size }
        $s2 = SD $r 0x17; if ($s2) { $kb = if ($s2 -band 0x80000000) { ($s2 -band 0x7FFFFFFF) * 64 } else { $s2 } }
        $mode = @('write-through', 'write-back', 'varies', 'unknown')[($cfg -shr 8) -band 3]
        $ecc = @{ 3 = 'no ECC'; 4 = 'parity'; 5 = 'single-bit ECC'; 6 = 'multi-bit ECC' }[[int](SB $r 0x10)]
        $ty = @{ 3 = 'instruction'; 4 = 'data'; 5 = 'unified' }[[int](SB $r 0x11)]
        KV "SMBIOS cache '$(SS $r 4)'" ("L$lvl $ty, $kb KB, $($SmbAssoc[[int](SB $r 0x12)]), $mode, $ecc")
    }
}

function Deep-RAM {
    $smb = Get-Smbios
    Sec 'DEEP SCAN  //  MEMORY  //  SMBIOS type 16 / 17 / 19 + live state'
    foreach ($a in ($smb | Where-Object { $_.Type -eq 16 })) {
        Sub 'Memory controller array (type 16)'
        KV 'Location / use' ("$(@{3='system board';4='ISA';5='EISA';6='PCI'}[[int](SB $a 4)]) / $(@{3='system memory';4='video memory';5='flash';6='NVRAM';7='cache'}[[int](SB $a 5)])")
        KV 'Error correction' (@{ 1 = 'other'; 2 = 'unknown'; 3 = 'none'; 4 = 'parity'; 5 = 'single-bit ECC'; 6 = 'multi-bit ECC'; 7 = 'CRC' }[[int](SB $a 6)])
        $mc = SD $a 7; if ($mc -eq 0x80000000) { $mcb = SQ $a 0x0F } else { $mcb = [uint64]$mc * 1KB }
        KV 'Max capacity' (Format-Bytes $mcb)
        KV 'Slots' (SW $a 0x0D)
    }
    $chan = 0
    foreach ($m in ($smb | Where-Object { $_.Type -eq 17 })) {
        $loc = SS $m 0x10; $bank = SS $m 0x11
        $sz = SW $m 0x0C
        if (-not $sz) { Sub "Slot $loc ($bank)  -  EMPTY"; continue }
        $chan++
        $bytes = if ($sz -eq 0x7FFF) { [uint64](SD $m 0x1C) * 1MB } elseif ($sz -band 0x8000) { [uint64]($sz -band 0x7FFF) * 1KB } else { [uint64]$sz * 1MB }
        Sub "Slot $loc ($bank)  -  $(Format-Bytes $bytes)"
        $mt = SB $m 0x12
        KV 'Memory type' ("$($MemTypes[[int]$mt])  (SMBIOS 0x{0:X2})" -f $mt)
        KV 'Form factor' (@{ 1 = 'other'; 2 = 'unknown'; 3 = 'SIMM'; 4 = 'SIP'; 5 = 'chip'; 6 = 'DIP'; 7 = 'ZIP'; 8 = 'proprietary card'; 9 = 'DIMM'; 10 = 'TSOP'; 11 = 'row of chips'; 12 = 'RIMM'; 13 = 'SO-DIMM'; 14 = 'SRIMM'; 15 = 'FB-DIMM'; 16 = 'die'; 17 = 'CAMM' }[[int](SB $m 0x0E)])
        $td = SW $m 0x13
        KV 'Type detail' (Get-Bits $td @{ 1 = 'other'; 2 = 'unknown'; 3 = 'fast-paged'; 4 = 'static column'; 5 = 'pseudo-static'; 6 = 'RAMBUS'; 7 = 'synchronous'; 8 = 'CMOS'; 9 = 'EDO'; 10 = 'window DRAM'; 11 = 'cache DRAM'; 12 = 'non-volatile'; 13 = 'registered (buffered)'; 14 = 'unbuffered'; 15 = 'LRDIMM' })
        KV 'Module manufacturer (string)' (SS $m 0x17)
        KVo 'Module manufacturer (JEDEC)' (Get-Jep (SW $m 0x2C))
        if ((SW $m 0x2E)) { KV 'Module product ID' ('0x{0:X4}' -f (SW $m 0x2E)) }
        KVo 'DRAM chip manufacturer (JEDEC)' (Get-Jep (SW $m 0x30))
        KVo 'DRAM chip product ID' $(if (SW $m 0x32) { '0x{0:X4}' -f (SW $m 0x32) })
        $part = "$(SS $m 0x1A)".Trim()
        KV 'Part number' $part
        KV 'Serial number' (SS $m 0x18)
        KVo 'Asset tag' (SS $m 0x19)
        KVo 'Module firmware' (SS $m 0x2B)
        $spd = SW $m 0x15; if ($spd -eq 0xFFFF) { $spd = SD $m 0x54 }
        $cspd = SW $m 0x20; if ($cspd -eq 0xFFFF) { $cspd = SD $m 0x58 }
        KV 'Max / configured speed' "$spd / $cspd MT/s"
        KV 'Real clock' ('{0} MHz (DDR = 2 transfers per clock)' -f [int]($cspd / 2))
        $cl = $null
        if ($part -match '^KF\d{3}C(\d{2})' -or $part -match '\d{4}C(\d{2})(?:\D|$)' -or $part -match 'C(\d{2})$') { $cl = [int]$Matches[1] }
        if ($cl -and $cspd) { KV 'CAS latency (from part number)' ('CL{0}  ->  true latency {1:N2} ns' -f $cl, ($cl * 2000 / $cspd)) }
        KV 'Voltage min / max / configured' ('{0:N3} / {1:N3} / {2:N3} V' -f ((SW $m 0x22) / 1000), ((SW $m 0x24) / 1000), ((SW $m 0x26) / 1000))
        KV 'Ranks' ((SB $m 0x1B) -band 0xF)
        KV 'Data / total width' "$(SW $m 0x0A) / $(SW $m 0x08) bits$(if ((SW $m 0x08) -gt (SW $m 0x0A)) { '  (extra bits = ECC)' })"
        KVo 'Memory technology' (@{ 1 = 'other'; 2 = 'unknown'; 3 = 'DRAM'; 4 = 'NVDIMM-N'; 5 = 'NVDIMM-F'; 6 = 'NVDIMM-P'; 7 = 'Optane persistent memory' }[[int](SB $m 0x28)])
        if ((SQ $m 0x3C)) { KV 'Volatile size' (Format-Bytes (SQ $m 0x3C)) }
        if ((SW $m 0x5C)) { KV 'PMIC (power chip) maker' (Get-Jep (SW $m 0x5C)); KVo 'PMIC revision' ('0x{0:X4}' -f (SW $m 0x5E)) }
        if ((SW $m 0x60)) { KV 'RCD (register) maker' (Get-Jep (SW $m 0x60)); KVo 'RCD revision' ('0x{0:X4}' -f (SW $m 0x62)) }
        KV 'SMBIOS handle' ('0x{0:X4}  (record length {1} bytes)' -f $m.Handle, $m.D.Length)
        KV 'Raw SMBIOS record' (Hex $m.D 96)
    }
    $sticks = @(Q Win32_PhysicalMemory)
    if ($sticks.Count) {
        $cspd = ($sticks | Measure-Object ConfiguredClockSpeed -Minimum).Minimum
        $chans = [Math]::Max(1, [Math]::Min(2, $sticks.Count))
        Sub 'Derived'
        KV 'Theoretical peak bandwidth' ('{0:N1} GB/s  ({1} MT/s x 8 bytes x {2} channel(s))' -f ($cspd * 8 * $chans / 1000), $cspd, $chans)
    }
    foreach ($r in ($smb | Where-Object { $_.Type -eq 19 })) {
        $s = SD $r 4; $en = SD $r 8
        if ($s -eq 0xFFFFFFFF) { $sb = SQ $r 0x0F; $eb = SQ $r 0x17 } else { $sb = [uint64]$s * 1KB; $eb = [uint64]$en * 1KB + 1023 }
        KV 'Physical address map (type 19)' ('0x{0:X} - 0x{1:X}  ({2})' -f $sb, $eb, (Format-Bytes ($eb - $sb + 1)))
    }
    Sub 'Live memory manager counters (every value)'
    Add-CimDump (Q Win32_PerfFormattedData_PerfOS_Memory | Select-Object -First 1)
    Note 'SPD timings beyond CL (tRCD, tRP, tRAS, sub-timings) and DRAM IC die revision are stored on the module EEPROM and need an SMBus driver to read.'
}

function Deep-Board {
    $smb = Get-Smbios
    Sec "DEEP SCAN  //  MOTHERBOARD & FIRMWARE  //  SMBIOS $($script:SmbVer), $($smb.Count) records"
    foreach ($r in ($smb | Where-Object { $_.Type -eq 0 })) {
        Sub 'BIOS (type 0)'
        KV 'Vendor' (SS $r 4); KV 'Version' (SS $r 5); KV 'Release date' (SS $r 8)
        KV 'BIOS release' "$(SB $r 0x14).$(SB $r 0x15)"
        $ec = SB $r 0x16; if ($ec -ne $null -and $ec -ne 255) { KV 'Embedded controller release' "$ec.$(SB $r 0x17)" }
        $rom = SB $r 9
        if ($rom -eq 255) { $er = SW $r 0x18; $u = @('MB', 'GB')[($er -shr 14) -band 1]; KV 'Flash ROM size' "$($er -band 0x3FFF) $u" } else { KV 'Flash ROM size' "$(64 * ($rom + 1)) KB" }
        $ch = SQ $r 0x0A
        KV 'Characteristics' (Get-Bits $ch @{ 4 = 'ISA'; 7 = 'PCI'; 9 = 'Plug and Play'; 10 = 'APM'; 11 = 'flash-upgradeable'; 12 = 'shadowing'; 15 = 'boot from CD'; 16 = 'selectable boot'; 19 = 'EDD'; 27 = '8042 keyboard'; 28 = 'serial'; 29 = 'printer'; 30 = 'CGA/mono video' })
        $x1 = SB $r 0x12; $x2 = SB $r 0x13
        KV 'Extended characteristics' ((@((Get-Bits $x1 @{ 0 = 'ACPI'; 1 = 'USB legacy'; 3 = 'LS-120 boot'; 4 = 'ATAPI ZIP boot'; 5 = '1394 boot'; 6 = 'smart battery' }), (Get-Bits $x2 @{ 0 = 'BIOS boot spec'; 1 = 'network boot key'; 2 = 'targeted content distribution'; 3 = 'UEFI'; 4 = 'virtual machine'; 5 = 'manufacturing mode capable'; 6 = 'manufacturing mode enabled' })) | Where-Object { $_ }) -join ', ')
    }
    foreach ($r in ($smb | Where-Object { $_.Type -eq 1 })) {
        Sub 'System (type 1)'
        KV 'Manufacturer' (SS $r 4); KV 'Product' (SS $r 5); KV 'Version' (SS $r 6); KV 'Serial' (SS $r 7)
        if ($r.D.Length -ge 0x18) { $u = New-Object byte[] 16; [Array]::Copy($r.D, 8, $u, 0, 16); KV 'UUID' ([Guid]$u).ToString().ToUpper() }
        KV 'Wake-up type' (@{ 1 = 'other'; 2 = 'unknown'; 3 = 'APM timer'; 4 = 'modem ring'; 5 = 'LAN remote'; 6 = 'power switch'; 7 = 'PCI PME#'; 8 = 'AC power restored' }[[int](SB $r 0x18)])
        KVo 'SKU' (SS $r 0x19); KVo 'Family' (SS $r 0x1A)
    }
    foreach ($r in ($smb | Where-Object { $_.Type -eq 2 })) {
        Sub 'Baseboard (type 2)'
        KV 'Manufacturer' (SS $r 4); KV 'Product' (SS $r 5); KV 'Version' (SS $r 6); KV 'Serial' (SS $r 7); KVo 'Asset tag' (SS $r 8)
        KVo 'Feature flags' (Get-Bits (SB $r 9) @{ 0 = 'hosting board'; 1 = 'needs daughter board'; 2 = 'removable'; 3 = 'replaceable'; 4 = 'hot-swappable' })
        KVo 'Location in chassis' (SS $r 0x0A)
    }
    foreach ($r in ($smb | Where-Object { $_.Type -eq 3 })) {
        Sub 'Chassis (type 3)'
        KV 'Manufacturer' (SS $r 4); KV 'Type' $ChassisMap[[int]((SB $r 5) -band 0x7F)]; KVo 'Serial' (SS $r 7)
        KV 'Boot-up / PSU / thermal state' ("$($SmbStatus[[int](SB $r 9)]) / $($SmbStatus[[int](SB $r 0x0A)]) / $($SmbStatus[[int](SB $r 0x0B)])")
        KV 'Security status' (@{ 1 = 'other'; 2 = 'unknown'; 3 = 'none'; 4 = 'external interface locked out'; 5 = 'external interface enabled' }[[int](SB $r 0x0C)])
    }
    $slots = @($smb | Where-Object { $_.Type -eq 9 })
    if ($slots.Count) {
        Sub "Expansion slots (type 9)  -  $($slots.Count) slots"
        foreach ($r in $slots) {
            $use = @{ 3 = 'available'; 4 = 'IN USE'; 5 = 'unavailable' }[[int](SB $r 7)]
            $df = SB $r 0x10
            $loc = if ($null -ne $df -and (SW $r 0x0D) -ne 0xFFFF) { '  bus {0} dev {1} fn {2}' -f (SB $r 0x0F), ($df -shr 3), ($df -band 7) } else { '' }
            KV (SS $r 4) ("$(Get-SlotType (SB $r 5)), $($SmbSlotWidth[[int](SB $r 6)]) wide, $use$loc") $(if ($use -eq 'IN USE') { 'ok' } else { '' })
        }
    }
    $ports = @($smb | Where-Object { $_.Type -eq 8 })
    if ($ports.Count) {
        Sub "Port connectors (type 8)  -  $($ports.Count)"
        $ptn = @{ 0x05 = 'parallel'; 0x09 = 'serial'; 0x0D = 'PS/2 keyboard'; 0x0E = 'PS/2 mouse'; 0x10 = 'USB'; 0x11 = 'FireWire'; 0x1C = 'video'; 0x1D = 'audio'; 0x1F = 'network'; 0x20 = 'SATA'; 0x21 = 'SAS'; 0x22 = 'DisplayPort'; 0x23 = 'Thunderbolt'; 0xFF = 'other / internal header' }
        foreach ($r in $ports) {
            $in = SS $r 4; $ex = SS $r 6; if ($in -eq 'None') { $in = $null }; if ($ex -eq 'None') { $ex = $null }; $n = $in; if (-not $n) { $n = $ex }; if (-not $n) { $n = '(unnamed)' }
            $side = if ($in -and $ex) { "internal '$in' / external '$ex'" } elseif ($ex) { 'external (back panel)' } else { 'internal header' }
            $pt = $ptn[[int](SB $r 8)]; if (-not $pt) { $pt = 'type 0x{0:X2}' -f (SB $r 8) }
            KV $n "$pt, $side"
        }
    }
    $onb = @($smb | Where-Object { $_.Type -eq 41 })
    if ($onb.Count) {
        Sub 'Onboard devices (type 41)'
        foreach ($r in $onb) {
            $t = SB $r 5; $df = SB $r 0x0A
            KV (SS $r 4) ('{0}, {1}, bus {2} dev {3} fn {4}' -f (@{ 1 = 'other'; 3 = 'video'; 4 = 'SCSI'; 5 = 'Ethernet'; 6 = 'Token Ring'; 7 = 'sound'; 8 = 'PATA'; 9 = 'SATA'; 10 = 'SAS'; 11 = 'wireless LAN'; 12 = 'Bluetooth'; 13 = 'WWAN'; 14 = 'eMMC'; 15 = 'NVMe'; 16 = 'UFS' }[[int]($t -band 0x7F)]), $(if ($t -band 0x80) { 'enabled' } else { 'disabled' }), (SB $r 9), ($df -shr 3), ($df -band 7))
        }
    }
    foreach ($r in ($smb | Where-Object { $_.Type -eq 43 })) {
        Sub 'TPM device (type 43)'
        KV 'Vendor ID' ([Text.Encoding]::ASCII.GetString($r.D, 4, 4).Trim([char]0, ' '))
        KV 'Spec version' "$(SB $r 8).$(SB $r 9)"
        KV 'Firmware version' ('{0:X8}.{1:X8}' -f (SD $r 0x0A), (SD $r 0x0E))
        KVo 'Description' (SS $r 0x12)
    }
    foreach ($r in ($smb | Where-Object { $_.Type -eq 45 })) {
        Sub "Firmware inventory (type 45): $(SS $r 4)"
        KVo 'Version' (SS $r 5); KVo 'Firmware ID' (SS $r 7); KVo 'Release date' (SS $r 9); KVo 'Manufacturer' (SS $r 0x0A)
    }
    $oem = @($smb | Where-Object { $_.Type -in 11, 12 })
    foreach ($r in $oem) { Sub $(if ($r.Type -eq 11) { 'OEM strings (type 11)' } else { 'System config options (type 12)' }); $i = 0; foreach ($s in $r.S) { $i++; KV "#$i" $s } }
    foreach ($r in ($smb | Where-Object { $_.Type -eq 32 })) { Sub 'Last boot (type 32)'; $bs = SB $r 0x0A; KV 'Boot status' $(if ($bs -eq 0) { 'no errors detected' } else { "code $bs" }) $(if ($bs -eq 0) { 'ok' } else { 'warn' }) }

    Sub 'SMBIOS record census'
    $smbNames = @{ 0 = 'BIOS'; 1 = 'system'; 2 = 'baseboard'; 3 = 'chassis'; 4 = 'processor'; 7 = 'cache'; 8 = 'port connector'; 9 = 'system slot'; 10 = 'onboard device (old)'; 11 = 'OEM strings'; 12 = 'config options'; 13 = 'BIOS language'; 14 = 'group association'; 16 = 'memory array'; 17 = 'memory device'; 19 = 'memory array map'; 20 = 'memory device map'; 26 = 'voltage probe'; 27 = 'cooling device'; 28 = 'temperature probe'; 29 = 'current probe'; 32 = 'boot information'; 34 = 'management device'; 35 = 'management component'; 36 = 'management threshold'; 39 = 'power supply'; 40 = 'additional info'; 41 = 'onboard device'; 43 = 'TPM'; 44 = 'processor additional info'; 45 = 'firmware inventory'; 46 = 'string property'; 127 = 'end of table' }
    foreach ($g in ($smb | Group-Object Type | Sort-Object { [int]$_.Name })) {
        $tn = $smbNames[[int]$g.Name]; if (-not $tn) { $tn = if ([int]$g.Name -ge 128) { 'OEM-specific (vendor secret)' } else { '' } }
        KV ("type {0,3}  {1}" -f [int]$g.Name, $tn) "$($g.Count) record(s)" }

    if ($Native) {
        $ids = @([NN8T.Sys]::FirmwareTableIds('ACPI'))
        Sub "ACPI tables published by the firmware ($($ids.Count))"
        $seen = @{}
        foreach ($id in $ids) {
            if ($seen[$id]) { $seen[$id]++; continue }; $seen[$id] = 1
            $t = [NN8T.Sys]::FirmwareTable('ACPI', $id)
            if ($t.Length -lt 36) { continue }
            $sig = [Text.Encoding]::ASCII.GetString($t, 0, 4)
            $txt = 'len {0,6}  rev {1}  OEM "{2}" table "{3}" rev 0x{4:X}  creator "{5}"' -f $t.Length, $t[8], [Text.Encoding]::ASCII.GetString($t, 10, 6).Trim(), [Text.Encoding]::ASCII.GetString($t, 16, 8).Trim(), [BitConverter]::ToUInt32($t, 24), [Text.Encoding]::ASCII.GetString($t, 28, 4).Trim()
            switch ($sig) {
                'FACP' { if ($t.Length -gt 45) { $txt += '  | PM profile: ' + @('unspecified', 'desktop', 'mobile', 'workstation', 'enterprise server', 'SOHO server', 'appliance PC', 'performance server', 'tablet')[[Math]::Min(8, $t[45])] } }
                'MCFG' { if ($t.Length -ge 56) { $txt += ('  | PCIe ECAM base 0x{0:X}, buses {1}-{2}' -f [BitConverter]::ToUInt64($t, 44), $t[54], $t[55]) } }
                'APIC' { $o = 44; $la = 0; while ($o + 2 -le $t.Length) { $et = $t[$o]; $el = $t[$o + 1]; if ($el -lt 2) { break }; if ($et -eq 0 -or $et -eq 9) { $la++ }; $o += $el }; $txt += "  | $la processor APIC entries" }
                'DMAR' { $txt += '  | Intel VT-d (IOMMU) is ON' }
                'IVRS' { $txt += '  | AMD-Vi (IOMMU) is ON' }
                'HPET' { $txt += '  | high precision event timer' }
                'BGRT' { $txt += '  | boot logo graphics' }
                'TPM2' { $txt += '  | TPM 2.0 interface' }
                'WSMT' { $txt += '  | SMM security mitigations' }
                'WPBT' { $txt += '  | firmware hands Windows a program to run at every boot (vendor auto-installer)' }
                'LPIT' { $txt += '  | low-power idle states' }
                'FPDT' { $txt += '  | firmware boot performance records' }
                'PHAT' { $txt += '  | platform health assessment' }
                'NHLT' { $txt += '  | audio DSP / mic endpoints' }
                'SSDT' { $txt += '  | secondary AML code' }
            }
            KV $sig $txt
        }
        $dsdt = [NN8T.Sys]::FirmwareTable('ACPI', [BitConverter]::ToUInt32([Text.Encoding]::ASCII.GetBytes('DSDT'), 0))
        if ($dsdt.Length -ge 36) { KV 'DSDT' ('len {0,6}  rev {1}  OEM "{2}" table "{3}"  | main AML code of the board' -f $dsdt.Length, $dsdt[8], [Text.Encoding]::ASCII.GetString($dsdt, 10, 6).Trim(), [Text.Encoding]::ASCII.GetString($dsdt, 16, 8).Trim()) }
        $sigs = @($ids | ForEach-Object { [Text.Encoding]::ASCII.GetString([BitConverter]::GetBytes([uint32]$_)) })
        if ($sigs -notcontains 'DMAR' -and $sigs -notcontains 'IVRS') { Note 'no DMAR / IVRS table: the IOMMU (VT-d / AMD-Vi) is switched off in BIOS' }
        foreach ($k in @($seen.Keys)) { if ($seen[$k] -gt 1) { $s = [Text.Encoding]::ASCII.GetString([BitConverter]::GetBytes([uint32]$k)); Note "$s appears $($seen[$k]) times (only the first copy is readable through Windows)" } }
    }
}

function Add-SmiFull {
    if (-not $script:SmiMap) { return }
    Sub "nvidia-smi  -  every reading ($($script:SmiMap.Count) values)"
    foreach ($k in $script:SmiMap.Keys) {
        $v = $script:SmiMap[$k]; if (-not $v -or $v -eq 'N/A') { continue }
        KV ($k -replace '^GPU [0-9A-Fa-f:.]+/', '') $v
    }
}

function Add-DxDiag([string]$CardName) {
    $tmp = Join-Path $env:TEMP 'nn8t_dxdiag.txt'
    Remove-Item $tmp -ErrorAction SilentlyContinue
    $p = Start-Process dxdiag.exe -ArgumentList "/t `"$tmp`"" -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
    if (-not $p) { return }
    for ($i = 0; $i -lt 60 -and -not (Test-Path $tmp); $i++) { Start-Sleep -Milliseconds 500 }
    $null = $p.WaitForExit(15000)
    if (-not (Test-Path $tmp)) { Note 'dxdiag did not answer in time'; return }
    $lines = Get-Content $tmp -ErrorAction SilentlyContinue
    $dx = $lines | Where-Object { $_ -match '^\s*DirectX Version:' } | Select-Object -First 1
    Sub 'DirectX / WDDM (dxdiag)'
    if ($dx) { KV 'DirectX version' (($dx -split ':', 2)[1]) }
    $start = -1
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^\s*Card name:\s*(.+)$' -and $Matches[1].Trim() -eq $CardName) { $start = $i; break } }
    if ($start -lt 0) { return }
    for ($i = $start; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]; if (-not $ln.Trim()) { break }
        if ($ln -match '^\s*([^:]{2,40}):\s*(.*)$') { KV $Matches[1].Trim() $Matches[2].Trim() }
    }
}

function Deep-GPU($vc) {
    Sec "DEEP SCAN  //  GPU  //  $($vc.Name)"
    $ids = Get-PciIds $vc.PNPDeviceID
    Sub 'Silicon & board'
    KV 'GPU vendor / device' ('{0} 0x{1} / 0x{2} rev 0x{3}' -f (Get-VendorName $ids.Ven), $ids.Ven, $ids.Dev, $ids.Rev)
    $aib = $AibVendors[$ids.SubVen]; if (-not $aib) { $aib = 'unknown' }
    KV 'Board maker / board ID' ('{0} 0x{1} / 0x{2}' -f $aib, $ids.SubVen, $ids.SubDev)
    $l = Get-PcieLink $vc.PNPDeviceID; if ($l) { KV 'PCIe link' (Format-Link $l) }
    if ($ids.Ven -eq '10DE' -and $script:SmiMap) {
        KV 'Architecture' (Smi 'Product Architecture'); KV 'VBIOS' (Smi 'VBIOS Version'); KV 'BAR1 aperture' (Smi 'BAR1 Memory Usage/Total')
        Add-SmiFull
    }
    Add-DxDiag $vc.Name
    Add-DeviceDNA $vc.PNPDeviceID 'GPU'
}

# ---------------------------------------------------------------- EDID
function Get-Dtd($b, [int]$o) {
    $pc = ($b[$o] + ($b[$o + 1] -shl 8)) * 10000
    if (-not $pc) { return $null }
    $ha = $b[$o + 2] + (($b[$o + 4] -shr 4) -shl 8); $hb = $b[$o + 3] + (($b[$o + 4] -band 0xF) -shl 8)
    $va = $b[$o + 5] + (($b[$o + 7] -shr 4) -shl 8); $vb = $b[$o + 6] + (($b[$o + 7] -band 0xF) -shl 8)
    $hz = $pc / (($ha + $hb) * ($va + $vb))
    $mmw = $b[$o + 12] + (($b[$o + 14] -shr 4) -shl 8); $mmh = $b[$o + 13] + (($b[$o + 14] -band 0xF) -shl 8)
    $il = if ($b[$o + 17] -band 0x80) { 'i' } else { 'p' }
    '{0}x{1}{2} @ {3:N3} Hz  (pixel clock {4:N2} MHz, blanking {5}x{6}, image {7}x{8} mm)' -f $ha, $va, $il, $hz, ($pc / 1e6), $hb, $vb, $mmw, $mmh
}
function Get-EdidText($b, [int]$o) { (-join ($b[($o + 5)..($o + 17)] | ForEach-Object { [char]$_ }) -replace "`n.*$", '').Trim() }
function Add-EdidDescriptor($b, [int]$o, [int]$n) {
    if ($b[$o] -ne 0 -or $b[$o + 1] -ne 0) { KV "Detailed timing #$n" (Get-Dtd $b $o) $(if ($n -eq 1) { 'ok' } else { '' }); return }
    $tag = $b[$o + 3]
    switch ($tag) {
        0xFF { KV 'Serial number (text)' (Get-EdidText $b $o) }
        0xFE { KV 'Unspecified text' (Get-EdidText $b $o) }
        0xFC { KV 'Monitor name' (Get-EdidText $b $o) }
        0xFD {
            $f = $b[$o + 4]
            $vmin = $b[$o + 5] + $(if (($f -band 3) -eq 3) { 255 } else { 0 }); $vmax = $b[$o + 6] + $(if ($f -band 2) { 255 } else { 0 })
            $hmin = $b[$o + 7] + $(if (($f -band 0xC) -eq 0xC) { 255 } else { 0 }); $hmax = $b[$o + 8] + $(if ($f -band 8) { 255 } else { 0 })
            KV 'Range limits' ('vertical {0}-{1} Hz, horizontal {2}-{3} kHz, max pixel clock {4} MHz' -f $vmin, $vmax, $hmin, $hmax, ($b[$o + 9] * 10)) 'ok'
        }
        0xFB { KV 'White point data' (($b[($o + 5)..($o + 17)] | ForEach-Object { $_.ToString('X2') }) -join ' ') }
        0xF7 { KV 'Established timings III' 'present' }
        0xF8 { KV 'CVT 3-byte timings' 'present' }
        0x10 { }
        default { KV ('Descriptor tag 0x{0:X2}' -f $tag) (($b[($o + 4)..($o + 17)] | ForEach-Object { $_.ToString('X2') }) -join ' ') }
    }
}
function Add-Cta($b, [int]$o) {
    Sub "CTA-861 extension (revision $($b[$o + 1]))"
    $dtd = $b[$o + 2]; $fl = $b[$o + 3]
    KV 'Capabilities' ((Get-Bits $fl @{ 7 = 'underscan'; 6 = 'basic audio'; 5 = 'YCbCr 4:4:4'; 4 = 'YCbCr 4:2:2' }) + "; $($fl -band 0xF) native timing(s)")
    $vicNames = @{ 1 = '640x480p60'; 2 = '480p60'; 3 = '480p60 wide'; 4 = '720p60'; 5 = '1080i60'; 6 = '480i60'; 7 = '480i60 wide'; 16 = '1080p60'; 17 = '576p50'; 18 = '576p50 wide'; 19 = '720p50'; 20 = '1080i50'
        21 = '576i50'; 22 = '576i50 wide'; 31 = '1080p50'; 32 = '1080p24'; 33 = '1080p25'; 34 = '1080p30'; 47 = '720p120'; 63 = '1080p120'; 64 = '1080p100'
        93 = '2160p24'; 94 = '2160p25'; 95 = '2160p30'; 96 = '2160p50'; 97 = '2160p60'; 102 = '4096x2160p60'; 117 = '2160p100'; 118 = '2160p120' }
    $i = $o + 4; $end = $o + $dtd; if ($dtd -lt 4) { $end = $o + 4 }
    while ($i -lt $end -and $i -lt $b.Count) {
        $tag = $b[$i] -shr 5; $len = $b[$i] -band 31; $p = $i + 1
        switch ($tag) {
            1 {
                for ($k = 0; $k + 2 -lt $len; $k += 3) {
                    $fmt = ($b[$p + $k] -shr 3) -band 0xF; $chn = ($b[$p + $k] -band 7) + 1
                    $rates = Get-Bits $b[$p + $k + 1] @{ 0 = '32'; 1 = '44.1'; 2 = '48'; 3 = '88.2'; 4 = '96'; 5 = '176.4'; 6 = '192' }
                    KV 'Audio format' ('{0}, {1} ch, {2} kHz' -f (@{ 1 = 'LPCM'; 2 = 'AC-3'; 7 = 'DTS'; 10 = 'E-AC-3 (Dolby Digital+)'; 11 = 'DTS-HD'; 12 = 'Dolby TrueHD' }[[int]$fmt]), $chn, $rates)
                }
            }
            2 {
                $v = for ($k = 0; $k -lt $len; $k++) {
                    $x = $b[$p + $k]; $nat = ''
                    if ($x -ge 129 -and $x -le 192) { $x = $x -band 0x7F; $nat = ' (native)' }
                    $nm = $vicNames[[int]$x]; if (-not $nm) { $nm = "VIC$x" }; "$nm$nat"
                }
                KV 'TV video modes' ($v -join ', ')
            }
            3 {
                $oui = $b[$p] + ($b[$p + 1] -shl 8) + ($b[$p + 2] -shl 16)
                switch ($oui) {
                    0x000C03 {
                        $tx = 'HDMI 1.x block, physical address {0}.{1}.{2}.{3}' -f ($b[$p + 3] -shr 4), ($b[$p + 3] -band 0xF), ($b[$p + 4] -shr 4), ($b[$p + 4] -band 0xF)
                        if ($len -ge 6) { $dc = Get-Bits $b[$p + 5] @{ 6 = '48-bit'; 5 = '36-bit'; 4 = '30-bit'; 3 = '4:4:4' }; if ($dc) { $tx += "; deep color: $dc" } }
                        if ($len -ge 7 -and $b[$p + 6]) { $tx += "; max TMDS $($b[$p + 6] * 5) MHz" }
                        KV 'HDMI vendor block' $tx
                    }
                    0xC45DD8 {
                        $tx = "HDMI Forum v$($b[$p + 3]), max TMDS $($b[$p + 4] * 5) MHz"
                        if ($len -ge 7) { $frl = ($b[$p + 6] -shr 4); if ($frl) { $tx += '; HDMI 2.1 FRL up to ' + @('-', '3 Gbps x3', '6 Gbps x3', '6 Gbps x4', '8 Gbps x4', '10 Gbps x4', '12 Gbps x4 (48 Gbps)')[[Math]::Min(6, $frl)] } }
                        if ($len -ge 8) { $f8 = Get-Bits $b[$p + 7] @{ 1 = 'ALLM (auto low latency)'; 2 = 'FVA'; 3 = 'CNMVRR'; 4 = 'Cinema VRR'; 5 = 'M-delta' }; if ($f8) { $tx += "; $f8" } }
                        if ($len -ge 10) { $vmin = $b[$p + 8] -band 0x3F; $vmax = (($b[$p + 8] -shr 6) -shl 8) + $b[$p + 9]; if ($vmax) { $tx += "; HDMI VRR $vmin-$vmax Hz" } }
                        KV 'HDMI 2.x (Forum) block' $tx
                    }
                    0x00001A { if ($len -ge 8) { KV 'AMD FreeSync' ('version {0}, variable refresh {1}-{2} Hz' -f $b[$p + 3], $b[$p + 5], $b[$p + 6]) 'ok' } else { KV 'AMD FreeSync' 'supported' 'ok' } }
                    0x90848B { KV 'HDR10+' 'supported' 'ok' }
                    0x00D046 { KV 'Dolby Vision' 'supported' 'ok' }
                    default { KV 'Vendor block' ('OUI 0x{0:X6}, {1} bytes' -f $oui, $len) }
                }
            }
            4 { KV 'Speakers' (Get-Bits $b[$p] @{ 0 = 'FL/FR'; 1 = 'LFE'; 2 = 'FC'; 3 = 'RL/RR'; 4 = 'RC'; 5 = 'FLC/FRC'; 6 = 'RLC/RRC' }) }
            7 {
                $ext = $b[$p]
                switch ($ext) {
                    0 { KV 'Video capability' (Get-Bits $b[$p + 1] @{ 7 = 'quantization selectable (YCC)'; 6 = 'quantization selectable (RGB)' }) }
                    5 { KV 'Colorimetry' (Get-Bits ($b[$p + 1] + ($b[$p + 2] -shl 8)) @{ 0 = 'xvYCC601'; 1 = 'xvYCC709'; 2 = 'sYCC601'; 3 = 'opYCC601'; 4 = 'opRGB'; 5 = 'BT.2020 cYCC'; 6 = 'BT.2020 YCC'; 7 = 'BT.2020 RGB'; 15 = 'DCI-P3' }) }
                    6 {
                        $tx = 'EOTF: ' + (Get-Bits $b[$p + 1] @{ 0 = 'SDR'; 1 = 'HDR (traditional)'; 2 = 'PQ / HDR10'; 3 = 'HLG' })
                        if ($len -ge 4 -and $b[$p + 3]) { $mx = 50 * [Math]::Pow(2, $b[$p + 3] / 32); $tx += ('; max {0:N0} nits' -f $mx)
                            if ($len -ge 5 -and $b[$p + 4]) { $tx += ('; max frame-average {0:N0} nits' -f (50 * [Math]::Pow(2, $b[$p + 4] / 32))) }
                            if ($len -ge 6) { $tx += ('; min {0:N4} nits' -f ($mx * [Math]::Pow($b[$p + 5] / 255, 2) / 100)) } }
                        KV 'HDR static metadata' $tx 'ok'
                    }
                    7 { KV 'HDR dynamic metadata' 'present' }
                    14 { KV 'YCbCr 4:2:0 modes' 'present' }
                    15 { KV 'YCbCr 4:2:0 capability map' 'present' }
                    default { KV "Extended block $ext" "$len bytes" }
                }
            }
            default { KV "Data block tag $tag" "$len bytes" }
        }
        $i += $len + 1
    }
    $n = 0
    for ($d = $o + $dtd; $dtd -ge 4 -and $d + 18 -le $o + 127; $d += 18) {
        if ($b[$d] -eq 0 -and $b[$d + 1] -eq 0) { break }
        $n++; KV "Extra detailed timing #$n" (Get-Dtd $b $d)
    }
}
function Add-Edid([byte[]]$raw) {
    if (-not $raw -or $raw.Length -lt 128) { Note 'no EDID stored for this monitor'; return }
    $b = [int[]]$raw
    Sub 'EDID base block'
    $mid = ($b[8] -shl 8) -bor $b[9]
    $code = -join @([char](64 + (($mid -shr 10) -band 31)), [char](64 + (($mid -shr 5) -band 31)), [char](64 + ($mid -band 31)))
    KV 'Manufacturer ID' ("$code  $($EdidVendors[$code])")
    KV 'Product code' ('0x{0:X4}' -f ($b[10] + ($b[11] -shl 8)))
    $sn = [BitConverter]::ToUInt32($raw, 12); if ($sn -and $sn -ne 0x01010101) { KV 'Serial (numeric)' $sn }
    if ($b[16] -eq 255) { KV 'Model year' (1990 + $b[17]) } else { KV 'Manufactured' "week $($b[16]), $(1990 + $b[17])" }
    KV 'EDID version' "$($b[18]).$($b[19])"
    $vi = $b[20]
    if ($vi -band 0x80) {
        if ($b[19] -ge 4) {
            $depth = @('undefined', '6', '8', '10', '12', '14', '16', 'reserved')[($vi -shr 4) -band 7]
            $ifc = @{ 0 = 'interface not stated'; 1 = 'DVI'; 2 = 'HDMI-a'; 3 = 'HDMI-b'; 4 = 'MDDI'; 5 = 'DisplayPort' }[[int]($vi -band 0xF)]
            KV 'Input' "digital, $depth-bit per color, $ifc"
        } else { KV 'Input' 'digital' }
    } else { KV 'Input' 'analog' }
    KV 'Physical size' ('{0} x {1} cm  ({2:N1}" diagonal)' -f $b[21], $b[22], ([Math]::Sqrt($b[21] * $b[21] + $b[22] * $b[22]) / 2.54))
    if ($b[23] -ne 255) { KV 'Gamma' (($b[23] + 100) / 100) }
    KV 'Features' ((Get-Bits $b[24] @{ 7 = 'DPMS standby'; 6 = 'DPMS suspend'; 5 = 'DPMS active-off'; 2 = 'sRGB default'; 1 = 'preferred timing is native'; 0 = 'continuous frequency' }))
    $cx = { param($hi, $lo, $sh) (($b[$hi] -shl 2) -bor (($b[$lo] -shr $sh) -band 3)) / 1024 }
    $rx = & $cx 27 25 6; $ry = & $cx 28 25 4; $gx = & $cx 29 25 2; $gy = & $cx 30 25 0
    $bx = & $cx 31 26 6; $by = & $cx 32 26 4; $wx = & $cx 33 26 2; $wy = & $cx 34 26 0
    KV 'Primaries (CIE 1931 xy)' ('R {0:N3},{1:N3}  G {2:N3},{3:N3}  B {4:N3},{5:N3}  white {6:N3},{7:N3}' -f $rx, $ry, $gx, $gy, $bx, $by, $wx, $wy)
    $area = [Math]::Abs(($rx * ($gy - $by) + $gx * ($by - $ry) + $bx * ($ry - $gy)) / 2)
    KV 'Gamut size (xy area)' ('{0:N0}% of sRGB, {1:N0}% of DCI-P3, {2:N0}% of BT.2020' -f ($area / 0.1121 * 100), ($area / 0.1520 * 100), ($area / 0.2119 * 100))
    $et = @(); $etn = @('720x400@70', '720x400@88', '640x480@60', '640x480@67', '640x480@72', '640x480@75', '800x600@56', '800x600@60', '800x600@72', '800x600@75', '832x624@75', '1024x768@87i', '1024x768@60', '1024x768@70', '1024x768@75', '1280x1024@75', '1152x870@75')
    for ($i = 0; $i -lt 17; $i++) { $byte = $b[35 + [int][Math]::Floor($i / 8)]; if ($byte -band (0x80 -shr ($i % 8))) { $et += $etn[$i] } }
    KVo 'Established timings' ($et -join ', ')
    $st = @()
    for ($i = 38; $i -lt 54; $i += 2) {
        if (($b[$i] -eq 1 -and $b[$i + 1] -eq 1) -or $b[$i] -eq 0) { continue }
        $hpx = ($b[$i] + 31) * 8; $ar = @(@(10, 16), @(3, 4), @(4, 5), @(9, 16))[$b[$i + 1] -shr 6]
        $st += '{0}x{1}@{2}' -f $hpx, [int]($hpx * $ar[0] / $ar[1]), (($b[$i + 1] -band 0x3F) + 60)
    }
    KVo 'Standard timings' ($st -join ', ')
    $n = 0; foreach ($o in 54, 72, 90, 108) { if ($b[$o] -ne 0 -or $b[$o + 1] -ne 0) { $n++ }; Add-EdidDescriptor $b $o ([Math]::Max(1, $n)) }
    KV 'Extension blocks' $b[126]
    $ok = ((($b[0..127] | Measure-Object -Sum).Sum % 256) -eq 0)
    KV 'Checksum' $(if ($ok) { 'valid' } else { 'INVALID' }) $(if ($ok) { 'ok' } else { 'bad' })
    for ($x = 128; $x + 128 -le $b.Count; $x += 128) {
        switch ($b[$x]) { 0x02 { Add-Cta $b $x } 0x70 { Sub 'DisplayID extension'; KV 'DisplayID' "version $($b[$x + 1] -shr 4).$($b[$x + 1] -band 0xF)" } default { Sub ('Extension block tag 0x{0:X2}' -f $b[$x]) } }
    }
    Sub "Raw EDID ($($raw.Length) bytes)"
    for ($x = 0; $x -lt $raw.Length; $x += 16) { KV ('0x{0:X3}' -f $x) (Hex $raw[$x..([Math]::Min($raw.Length, $x + 16) - 1)] 16) }
}
function Deep-Monitor($mon) {
    Sec "DEEP SCAN  //  MONITOR  //  $($mon.FriendlyName)"
    $edid = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Enum\$($mon.InstanceId)\Device Parameters" -ErrorAction SilentlyContinue).EDID
    $wid = Q WmiMonitorID 'root\wmi' | Where-Object { $_.InstanceName -like "$($mon.InstanceId)*" } | Select-Object -First 1
    if ($wid) { Sub 'Identity (WMI)'; KV 'Name' (Convert-U16 $wid.UserFriendlyName); KV 'Serial' (Convert-U16 $wid.SerialNumberID) }
    Add-Edid $edid
    Add-DeviceDNA $mon.InstanceId 'Monitor'
}

# ---------------------------------------------------------------- NVMe
function U16([byte[]]$d, $o) { [int][BitConverter]::ToUInt16($d, $o) }
function U32([byte[]]$d, $o) { [uint32][BitConverter]::ToUInt32($d, $o) }
function U64([byte[]]$d, $o) { [uint64][BitConverter]::ToUInt64($d, $o) }
function Add-NvmeIdentify([byte[]]$d) {
    $asc = { param($o, $n) ([Text.Encoding]::ASCII.GetString($d, $o, $n)).Trim([char]0, ' ') }
    Sub 'NVMe Identify Controller (read from the SSD itself)'
    KV 'PCI vendor / subsystem' ('0x{0:X4} {1} / 0x{2:X4}' -f (U16 $d 0), (Get-VendorName ('{0:X4}' -f (U16 $d 0))), (U16 $d 2))
    KV 'Model' (& $asc 24 40); KV 'Serial number' (& $asc 4 20); KV 'Firmware revision' (& $asc 64 8)
    KV 'IEEE OUI (controller maker)' ('{0:X2}-{1:X2}-{2:X2}' -f $d[75], $d[74], $d[73])
    $ver = U32 $d 80; if ($ver) { KV 'NVMe spec version' ('{0}.{1}.{2}' -f ($ver -shr 16), (($ver -shr 8) -band 0xFF), ($ver -band 0xFF)) }
    KV 'Controller ID' (U16 $d 78)
    KV 'Max data transfer' $(if ($d[77]) { Format-Bytes ([Math]::Pow(2, $d[77]) * 4096) } else { 'no limit' })
    if ((U64 $d 280)) { KV 'Total capacity (TNVMCAP)' (Format-Bytes ([double](U64 $d 280))) }
    KV 'Namespaces' (U32 $d 516)
    $hp = U32 $d 272; $hm = U32 $d 276
    if ($hp) { KV 'DRAM cache' ('NONE - DRAM-less, borrows {0} (min {1}) of system RAM as Host Memory Buffer' -f (Format-Bytes ($hp * 4096.0)), (Format-Bytes ($hm * 4096.0))) 'caution' }
    else { KV 'DRAM cache' 'has its own DRAM (no Host Memory Buffer requested)' 'ok' }
    KV 'Volatile write cache' $(if ($d[525] -band 1) { 'present' } else { 'none' })
    KV 'Warning / critical temp' ('{0} / {1} C' -f ((U16 $d 266) - 273), ((U16 $d 268) - 273))
    $mn = U16 $d 324; $mx = U16 $d 326; if ($mn -or $mx) { KV 'Host thermal management range' ('{0} - {1} C' -f ($mn - 273), ($mx - 273)) }
    KV 'Resume / entry latency (RTD3)' ('{0:N1} / {1:N1} ms' -f ((U32 $d 84) / 1000), ((U32 $d 88) / 1000))
    KV 'Firmware slots' ('{0} slot(s){1}{2}' -f (($d[260] -shr 1) -band 7), $(if ($d[260] -band 1) { ', slot 1 read-only' }), $(if ($d[260] -band 0x10) { ', update without reset' }))
    KV 'Admin commands' (Get-Bits (U16 $d 256) @{ 0 = 'security send/receive'; 1 = 'format'; 2 = 'firmware update'; 3 = 'namespace mgmt'; 4 = 'self-test'; 5 = 'directives'; 6 = 'NVMe-MI'; 7 = 'virtualization'; 8 = 'doorbell buffer'; 9 = 'LBA status' })
    KV 'I/O commands' (Get-Bits (U16 $d 520) @{ 0 = 'compare'; 1 = 'write uncorrectable'; 2 = 'TRIM (dataset mgmt)'; 3 = 'write zeroes'; 4 = 'save/select features'; 5 = 'reservations'; 6 = 'timestamp'; 7 = 'verify' })
    KVo 'Sanitize' (Get-Bits (U32 $d 328) @{ 0 = 'crypto erase'; 1 = 'block erase'; 2 = 'overwrite' })
    KV 'Autonomous power states (APST)' $(if ($d[265] -band 1) { 'supported' } else { 'no' })
    KV 'Error log capacity' ("{0} entries" -f ($d[262] + 1))
    $nqn = & $asc 768 256; if ($nqn -and $nqn -ne '(null)') { KV 'NQN' $nqn }
    $nps = $d[263] + 1
    Sub "NVMe power states ($nps)"
    for ($i = 0; $i -lt $nps; $i++) {
        $o = 2048 + 32 * $i
        $mp = U16 $d $o; $sc = if ($d[$o + 3] -band 1) { 0.0001 } else { 0.01 }
        $op = if ($d[$o + 3] -band 2) { 'non-operational (sleep)' } else { 'operational' }
        KV "PS$i" ('{0:N2} W max, {1}, entry {2} us, exit {3} us' -f ($mp * $sc), $op, (U32 $d ($o + 4)), (U32 $d ($o + 8)))
    }
}
function Add-NvmeSmart([byte[]]$d) {
    Sub 'NVMe SMART / health log (read from the SSD itself)'
    $cw = $d[0]
    if ($cw -eq 0) { KV 'Critical warnings' 'none' 'ok' } else { KV 'Critical warnings' (Get-Bits $cw @{ 0 = 'spare below threshold'; 1 = 'temperature'; 2 = 'reliability degraded'; 3 = 'READ-ONLY mode'; 4 = 'backup failed'; 5 = 'PMR read-only' }) 'bad' }
    KV 'Composite temperature' ('{0} C' -f ((U16 $d 1) - 273))
    KV 'Available spare / threshold' ('{0}% / {1}%' -f $d[3], $d[4]) $(if ($d[3] -le $d[4]) { 'bad' } else { 'ok' })
    KV 'Life used' "$($d[5])%" $(if ($d[5] -ge 90) { 'bad' } elseif ($d[5] -ge 60) { 'warn' } else { 'ok' })
    KV 'Total read' (Format-Bytes ([double](U64 $d 32) * 512000))
    KV 'Total written (TBW)' (Format-Bytes ([double](U64 $d 48) * 512000))
    KV 'Host read / write commands' ('{0:N0} / {1:N0}' -f (U64 $d 64), (U64 $d 80))
    KV 'Controller busy time' ('{0:N0} min' -f (U64 $d 96))
    KV 'Power cycles' ('{0:N0}' -f (U64 $d 112))
    KV 'Power-on hours' ('{0:N0} h  (~{1:N1} years)' -f (U64 $d 128), ((U64 $d 128) / 8760))
    $us = U64 $d 144; KV 'Unsafe shutdowns' ('{0:N0}' -f $us) $(if ($us -gt 50) { 'caution' } else { '' })
    $me = U64 $d 160; KV 'Media / data integrity errors' $me $(if ($me) { 'bad' } else { 'ok' })
    KV 'Error log entries' (U64 $d 176)
    KV 'Time above warning / critical temp' ('{0} / {1} min' -f (U32 $d 192), (U32 $d 196))
    for ($i = 0; $i -lt 8; $i++) { $t = U16 $d (200 + 2 * $i); if ($t) { KV "Temperature sensor $($i + 1)" ('{0} C' -f ($t - 273)) } }
    KV 'Thermal throttling events (light / heavy)' ('{0} / {1}' -f (U32 $d 216), (U32 $d 220))
    KV 'Time throttled (light / heavy)' ('{0} / {1} s' -f (U32 $d 224), (U32 $d 228))
}
function Add-NvmeFwSlots([byte[]]$d) {
    Sub 'NVMe firmware slots'
    KV 'Active slot / next slot' ('{0} / {1}' -f ($d[0] -band 7), (($d[0] -shr 4) -band 7))
    for ($i = 1; $i -le 7; $i++) { $s = ([Text.Encoding]::ASCII.GetString($d, 8 * $i, 8)).Trim([char]0, ' '); if ($s) { KV "Slot $i" $s } }
}

function Deep-Disk($pd) {
    $n = [int]$pd.DeviceId
    Sec "DEEP SCAN  //  STORAGE  //  Disk $n  $($pd.FriendlyName)"
    if ($Native) {
        $isNvme = "$($pd.BusType)" -eq 'NVMe'
        if ($isNvme) {
            $idf = [NN8T.Sys]::NvmeQuery($n, 49, 1, 1, 0, 4096)
            if ($idf -and $idf.Length -ge 3072) { Add-NvmeIdentify $idf } elseif (-not $IsAdmin) { Note 'NVMe identify needs admin' } else { Note 'the NVMe driver refused the identify query' }
            $sm = [NN8T.Sys]::NvmeQuery($n, 50, 2, 2, 0, 512)
            if ($sm -and $sm.Length -ge 232) { Add-NvmeSmart $sm }
            $fw = [NN8T.Sys]::NvmeQuery($n, 50, 2, 3, 0, 512)
            if ($fw -and $fw.Length -ge 64) { Add-NvmeFwSlots $fw }
        }
        Sub 'Storage stack properties'
        $t = [NN8T.Sys]::StorageQuery($n, 8); if ($t -and $t.Length -ge 9) { KV 'TRIM' $(if ($t[8]) { 'enabled' } else { 'disabled' }) $(if ($t[8]) { 'ok' } else { 'warn' }) }
        $s = [NN8T.Sys]::StorageQuery($n, 7); if ($s -and $s.Length -ge 9) { KV 'Seek penalty' $(if ($s[8]) { 'yes (spinning disk)' } else { 'none (solid state)' }) }
        $w = [NN8T.Sys]::StorageQuery($n, 4)
        if ($w -and $w.Length -ge 27) {
            KV 'Write cache' ('{0}, {1}' -f @('unknown', 'none', 'write-back', 'write-through')[[Math]::Min(3, (U32 $w 8))], @('unknown', 'DISABLED', 'enabled')[[Math]::Min(2, (U32 $w 12))])
            KV 'Flush supported / power protected' ("$([bool]$w[24]) / $([bool]$w[25])")
        }
        $a = [NN8T.Sys]::StorageQuery($n, 6)
        if ($a -and $a.Length -ge 28) { KV 'Alignment' ('cache line {0} B, logical {1} B, physical {2} B, offset {3} B' -f (U32 $a 8), (U32 $a 16), (U32 $a 20), (U32 $a 24)) }
    }
    Sub 'Partitions'
    foreach ($p in (Get-Partition -DiskNumber $n -ErrorAction SilentlyContinue | Sort-Object PartitionNumber)) {
        $flags = @(); if ($p.IsBoot) { $flags += 'boot' }; if ($p.IsSystem) { $flags += 'system' }; if ($p.IsHidden) { $flags += 'hidden' }; if ($p.IsActive) { $flags += 'active' }
        $al = if ($p.Offset % 4096 -eq 0) { '4K-aligned' } else { 'NOT 4K-aligned' }
        KV "Partition $($p.PartitionNumber) $($p.DriveLetter)" ('{0}, {1}, offset {2} ({3}) {4}  {5}' -f $p.Type, (Format-Bytes $p.Size), $p.Offset, $al, ($flags -join ' '), $p.GptType) $(if ($al -like 'NOT*' -and $p.Type -ne 'Reserved') { 'warn' } else { '' })
    }
    $rc = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
    if ($rc) { Sub 'Windows reliability counters (every value)'; Add-CimDump $rc }
    Sub 'Windows storage object (every value)'
    Add-CimDump (Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_PhysicalDisk -Filter "DeviceId='$n'" -ErrorAction SilentlyContinue)
    $dd = Q Win32_DiskDrive | Where-Object { $_.Index -eq $n } | Select-Object -First 1
    if ($dd) {
        Add-DeviceDNA $dd.PNPDeviceID 'Disk'
        $par = Get-DevProp $dd.PNPDeviceID 'DEVPKEY_Device_Parent'
        if ($par -like 'PCI\*') { Add-DeviceDNA $par 'Controller' }
    }
}

function Deep-Net($na) {
    Sec "DEEP SCAN  //  NETWORK  //  $($na.Name): $($na.InterfaceDescription)"
    Sub 'Adapter object (every value)'
    Add-CimDump $na
    $hw = Get-NetAdapterHardwareInfo -Name $na.Name -ErrorAction SilentlyContinue
    if ($hw) { Sub 'Hardware location'; Add-CimDump $hw }
    Sub 'Driver advanced settings (registry keyword = value)  [allowed values]'
    foreach ($a in (Get-NetAdapterAdvancedProperty -Name $na.Name -AllProperties -ErrorAction SilentlyContinue | Sort-Object @{ e = { -not $_.DisplayName } }, DisplayName, RegistryKeyword)) {
        $allowed = ''; if ($a.ValidDisplayValues) { $allowed = '  [' + (@($a.ValidDisplayValues) -join ' | ') + ']' }
        $nm = $a.DisplayName; if (-not $nm) { $nm = "[hidden] $($a.RegistryKeyword)" }
        $dv = ''; if ($a.DisplayValue) { $dv = "  ($($a.DisplayValue))" }
        KV $nm ("$($a.RegistryKeyword) = $(@($a.RegistryValue) -join ',')$dv$allowed")
    }
    foreach ($pair in @(@('Receive side scaling (RSS)', 'Get-NetAdapterRss'), @('Receive segment coalescing (RSC)', 'Get-NetAdapterRsc'), @('Large send offload', 'Get-NetAdapterLso'),
                        @('Checksum offload', 'Get-NetAdapterChecksumOffload'), @('Interrupt moderation & power', 'Get-NetAdapterPowerManagement'), @('Traffic statistics', 'Get-NetAdapterStatistics'))) {
        $o = & $pair[1] -Name $na.Name -ErrorAction SilentlyContinue
        if ($o) { Sub $pair[0]; Add-CimDump $o }
    }
    $ip = Get-NetIPConfiguration -InterfaceIndex $na.ifIndex -Detailed -ErrorAction SilentlyContinue
    if ($ip) {
        Sub 'IP configuration'
        KV 'IPv4' (@($ip.IPv4Address | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })); KV 'IPv6' (@($ip.IPv6Address | ForEach-Object { $_.IPAddress }) + @($ip.IPv6LinkLocalAddress | ForEach-Object { $_.IPAddress }))
        KV 'Gateway' (@($ip.IPv4DefaultGateway | ForEach-Object { $_.NextHop })); KV 'DNS' (@($ip.DNSServer | ForEach-Object { $_.ServerAddresses }))
        KV 'Network profile' "$($ip.NetProfile.Name)  ($($ip.NetProfile.NetworkCategory))"
        $mtu = (Get-NetIPInterface -InterfaceIndex $na.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).NlMtu; KVo 'MTU' $mtu
    }
    if ($na.PnPDeviceID) { Add-DeviceDNA $na.PnPDeviceID 'Adapter' }
}

# ---------------------------------------------------------------- USB
function Get-UsbString([string]$Hub, [int]$Port, [int]$Idx) {
    if (-not $Idx) { return $null }
    $req = New-Object byte[] (12 + 255)
    [BitConverter]::GetBytes([uint32]$Port).CopyTo($req, 0)
    $req[4] = 0x80; $req[5] = 6; $req[6] = [byte]$Idx; $req[7] = 3; $req[8] = 0x09; $req[9] = 0x04; $req[10] = 255
    $o = [NN8T.Sys]::HubIoctl($Hub, 0x220410, $req, $req.Length)
    if (-not $o -or $o.Length -lt 15) { return $null }
    $l = [Math]::Min([int]$o[12], $o.Length - 12); if ($l -le 2) { return $null }
    [Text.Encoding]::Unicode.GetString($o, 14, $l - 2)
}
function Format-Bcd([int]$v) { '{0:X}.{1:X2}' -f ($v -shr 8), ($v -band 0xFF) }
function Get-UsbClass([int]$c) { @{ 0 = 'per-interface'; 1 = 'Audio'; 2 = 'Communications'; 3 = 'HID'; 5 = 'Physical'; 6 = 'Image'; 7 = 'Printer'; 8 = 'Mass storage'; 9 = 'Hub'; 10 = 'CDC data'; 11 = 'Smart card'; 14 = 'Video'; 15 = 'Healthcare'; 16 = 'Audio/Video'; 0xE0 = 'Wireless (Bluetooth)'; 0xEF = 'Miscellaneous'; 0xFE = 'Application specific'; 0xFF = 'Vendor specific' }[$c] }

function Deep-USB($dev) {
    $id = $dev.InstanceId
    $desc = Get-DevProp $id 'DEVPKEY_Device_BusReportedDeviceDesc'
    Sec "DEEP SCAN  //  USB  //  $(if ($desc) { $desc } else { $dev.FriendlyName })"
    $hub = Get-DevProp $id 'DEVPKEY_Device_Parent'
    $port = Get-DevProp $id 'DEVPKEY_Device_Address'
    $hubPath = $null
    if ($Native -and $hub) { $hubPath = [NN8T.Sys]::InterfacePath('f18a0e88-c30c-11d0-8815-00a0c906bed8', $hub) }
    if ($hubPath -and $port) {
        $in = New-Object byte[] 1024; [BitConverter]::GetBytes([uint32]$port).CopyTo($in, 0)
        $o = [NN8T.Sys]::HubIoctl($hubPath, 0x220448, $in, 1024)
        $speedIdx = 0
        if ($o -and $o.Length -ge 35) {
            $speedIdx = [int]$o[23]
            Sub 'USB device descriptor (read from the device)'
            KV 'Plugged into' ("hub port $port  ($((Get-PnpDevice -InstanceId $hub -ErrorAction SilentlyContinue).FriendlyName))")
            KV 'USB version (bcdUSB)' (Format-Bcd (U16 $o 6))
            KV 'Link speed now' (@('Low speed (1.5 Mbps)', 'Full speed (12 Mbps)', 'High speed (480 Mbps)', 'SuperSpeed (5 Gbps+)', 'SuperSpeed+')[[Math]::Min(4, $speedIdx)])
            $in2 = New-Object byte[] 16; [BitConverter]::GetBytes([uint32]$port).CopyTo($in2, 0); [BitConverter]::GetBytes([uint32]16).CopyTo($in2, 4); [BitConverter]::GetBytes([uint32]7).CopyTo($in2, 8)
            $o2 = [NN8T.Sys]::HubIoctl($hubPath, 0x22045C, $in2, 16)
            if ($o2 -and $o2.Length -ge 16) {
                $f2 = U32 $o2 12
                $pp = Get-Bits (U32 $o2 8) @{ 0 = 'USB 1.1'; 1 = 'USB 2.0'; 2 = 'USB 3.x' }
                $ss = Get-Bits $f2 @{ 0 = 'running at SuperSpeed'; 1 = 'SuperSpeed capable'; 2 = 'running at SuperSpeed+'; 3 = 'SuperSpeed+ capable' }
                KV 'Port supports' ((@($pp, $ss) | Where-Object { $_ }) -join '; ')
            }
            $vid = U16 $o 12; $pidv = U16 $o 14
            $vn = $UsbVendors['{0:X4}' -f $vid]
            KV 'Vendor ID / Product ID' ('0x{0:X4} {1} / 0x{2:X4}' -f $vid, $vn, $pidv)
            KV 'Device release (bcdDevice)' (Format-Bcd (U16 $o 16))
            KV 'Device class' ('{0} (0x{1:X2} / sub 0x{2:X2} / proto 0x{3:X2})' -f (Get-UsbClass $o[8]), $o[8], $o[9], $o[10])
            KV 'Control endpoint max packet' "$($o[11]) bytes"
            KVo 'Manufacturer string' (Get-UsbString $hubPath $port $o[18])
            KVo 'Product string' (Get-UsbString $hubPath $port $o[19])
            KVo 'Serial number string' (Get-UsbString $hubPath $port $o[20])
            KV 'Configurations / active' ('{0} / {1}' -f $o[21], $o[22])
            KV 'USB address / open pipes' ('{0} / {1}' -f (U16 $o 25), (U32 $o 27))
        }
        # full configuration descriptor
        $req = New-Object byte[] (12 + 2048); [BitConverter]::GetBytes([uint32]$port).CopyTo($req, 0)
        $req[4] = 0x80; $req[5] = 6; $req[7] = 2; [BitConverter]::GetBytes([uint16]2048).CopyTo($req, 10)
        $cd = [NN8T.Sys]::HubIoctl($hubPath, 0x220410, $req, $req.Length)
        if ($cd -and $cd.Length -gt 21) {
            $d = New-Object byte[] ($cd.Length - 12); [Array]::Copy($cd, 12, $d, 0, $d.Length)
            $i = 0; $iface = ''; $hz = @()
            while ($i + 2 -le $d.Length) {
                $l = [int]$d[$i]; $t = [int]$d[$i + 1]; if ($l -lt 2 -or $i + $l -gt $d.Length) { break }
                switch ($t) {
                    2 {
                        Sub ('Configuration {0}' -f $d[$i + 5])
                        $mpu = if ($speedIdx -ge 3) { 8 } else { 2 }
                        KV 'Max power draw' ('{0} mA' -f ($d[$i + 8] * $mpu))
                        $at7 = Get-Bits $d[$i + 7] @{ 6 = 'self-powered'; 5 = 'remote wake-up' }; if (-not ($d[$i + 7] -band 0x40)) { $at7 = (@('bus-powered', $at7) | Where-Object { $_ }) -join ', ' }
                        KV 'Attributes' $at7
                        KV 'Interfaces' $d[$i + 4]
                    }
                    4 {
                        $cls = $d[$i + 5]; $proto = $d[$i + 7]
                        $what = Get-UsbClass $cls
                        if ($cls -eq 3) { $what += @{ 1 = ' keyboard (boot)'; 2 = ' mouse (boot)' }[[int]$proto] }
                        $iface = "if $($d[$i + 2])"
                        KV ("Interface {0} alt {1}" -f $d[$i + 2], $d[$i + 3]) ('{0}, {1} endpoint(s){2}' -f $what, $d[$i + 4], $(if ($d[$i + 8]) { "  '$(Get-UsbString $hubPath $port $d[$i + 8])'" }))
                    }
                    0x21 { KV "  $iface HID descriptor" ('HID {0}, report descriptor {1} bytes' -f (Format-Bcd (U16 $d ($i + 2))), (U16 $d ($i + 7))) }
                    5 {
                        $ad = $d[$i + 2]; $at = $d[$i + 3] -band 3; $mps = (U16 $d ($i + 4)) -band 0x7FF; $bi = $d[$i + 6]
                        $dir = if ($ad -band 0x80) { 'IN' } else { 'OUT' }
                        $kind = @('control', 'isochronous', 'bulk', 'interrupt')[$at]
                        $txt = '{0} {1}, {2} bytes' -f $kind, $dir, $mps
                        if ($at -eq 3 -or $at -eq 1) {
                            if ($speedIdx -ge 2) { $us = 125 * [Math]::Pow(2, [Math]::Max(0, $bi - 1)) } else { $us = 1000 * [Math]::Max(1, $bi) }
                            $rate = 1e6 / $us; $txt += (', interval {0} -> {1:N3} ms = {2:N0} Hz' -f $bi, ($us / 1000), $rate)
                            if ($at -eq 3 -and $dir -eq 'IN') { $hz += $rate }
                        }
                        KV ("  $iface endpoint 0x{0:X2}" -f $ad) $txt
                    }
                    0x0B { KV 'Interface association' ('first if {0}, {1} interface(s), {2}' -f $d[$i + 2], $d[$i + 3], (Get-UsbClass $d[$i + 4])) }
                    0x30 { KV "  $iface SuperSpeed companion" ('max burst {0}' -f $d[$i + 2]) }
                }
                $i += $l
            }
            if ($hz.Count) { KV 'Polling rate (fastest IN endpoint)' ('{0:N0} Hz' -f ($hz | Measure-Object -Maximum).Maximum) 'ok' }
            Sub 'Raw configuration descriptor'
            for ($x = 0; $x -lt $d.Length; $x += 16) { KV ('0x{0:X3}' -f $x) (Hex $d[$x..([Math]::Min($d.Length, $x + 16) - 1)] 16) }
        }
    } else { Note 'could not open the parent USB hub - descriptors unavailable' }
    foreach ($ch in @(Get-DevProp $id 'DEVPKEY_Device_Children')) {
        if (-not $ch) { continue }
        Sub "Interface function: $((Get-PnpDevice -InstanceId $ch -ErrorAction SilentlyContinue).FriendlyName)"
        KV 'Instance' $ch
        foreach ($g in @(Get-DevProp $ch 'DEVPKEY_Device_Children')) { if ($g) { KV '  child' "$((Get-PnpDevice -InstanceId $g -ErrorAction SilentlyContinue).FriendlyName)  [$g]" } }
    }
    Add-DeviceDNA $id 'USB device'
}

function Deep-Any($dev) {
    Sec "DEEP SCAN  //  DEVICE  //  $($dev.FriendlyName)"
    Add-DeviceDNA $dev.InstanceId 'Device'
}

# ---------------------------------------------------------------- picker + runner
function Select-Item([string]$Title, [object[]]$Items, [scriptblock]$Label) {
    $Items = @($Items | Where-Object { $_ })
    if (-not $Items.Count) { if ($Interactive) { [Console]::WriteLine("$Margin$C_Warn$G_DOT nothing found for: $Title$R") }; return $null }
    if ($Items.Count -eq 1) { return $Items[0] }
    if (-not $Interactive) { return $Items[[Math]::Min([Math]::Max(1, $DeepPick), $Items.Count) - 1] }
    [Console]::WriteLine(); [Console]::WriteLine("$Margin$C_Cyan$G_ARR $Title$R")
    for ($i = 0; $i -lt $Items.Count; $i++) { [Console]::WriteLine(("$Margin  $C_Ok[{0,2}]$C_Text {1}$R" -f ($i + 1), (& $Label $Items[$i]))) }
    while ($true) {
        [Console]::Write("$Margin$C_Pink" + 'nn8t' + "$C_Dim@$C_Cyan" + 'deep' + $C_Dim + ':~$ ' + "$C_Text(number, Enter = back) $R$E[?25h")
        $in = "$([Console]::ReadLine())".Trim(); [Console]::Write("$E[?25l")
        if (-not $in -or $in -match '^[qQ]$') { return $null }
        $n = 0
        if ([int]::TryParse($in, [ref]$n) -and $n -ge 1 -and $n -le $Items.Count) { return $Items[$n - 1] }
    }
}

function Get-UsbDevices {
    $usb = @($script:PnpAll | Where-Object { $_.InstanceId -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\' })
    Import-DeviceProps @($usb | ForEach-Object { $_.InstanceId }) @('DEVPKEY_Device_BusReportedDeviceDesc', 'DEVPKEY_Device_Parent', 'DEVPKEY_Device_Address', 'DEVPKEY_Device_Children')
    $usb
}

function Invoke-Deep([string]$Target) {
    if (-not $script:InitDone) { Probe-Init; $script:InitDone = $true }
    $sel = $null
    switch ($Target) {
        'cpu' { $sel = 1 } 'ram' { $sel = 1 } 'board' { $sel = 1 }
        'gpu' { $sel = Select-Item 'choose a GPU' @(Q Win32_VideoController | Where-Object { $_.PNPDeviceID -like 'PCI\*' }) { param($x) $x.Name } }
        'monitor' { $sel = Select-Item 'choose a monitor' @($script:PnpAll | Where-Object { $_.Class -eq 'Monitor' }) { param($x) "$($x.FriendlyName)  [$($x.InstanceId)]" } }
        'disk' { $sel = Select-Item 'choose a disk' @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Sort-Object { [int]$_.DeviceId }) { param($x) "Disk $($x.DeviceId): $($x.FriendlyName)  ($($x.BusType), $(Format-Bytes $x.Size))" } }
        'net' { $sel = Select-Item 'choose a network adapter' @(Get-NetAdapter -ErrorAction SilentlyContinue | Sort-Object @{ e = { $_.Status -ne 'Up' } }, Name) { param($x) "$($x.Name): $($x.InterfaceDescription)  [$($x.Status)]" } }
        'usb' {
            $sel = Select-Item 'choose a USB device' @(Get-UsbDevices) { param($x)
                $vid = if ($x.InstanceId -match 'VID_([0-9A-F]{4})') { $Matches[1] }
                $d = Get-DevProp $x.InstanceId 'DEVPKEY_Device_BusReportedDeviceDesc'; $v = $UsbVendors[$vid]; if (-not $v) { $v = "VID $vid" }
                "$v  $d  ($($x.FriendlyName))" }
        }
        'any' {
            $q = $DeepSearch
            if ($Interactive) {
                [Console]::Write("$Margin$C_Cyan$G_ARR search devices (name or ID): $R$E[?25h"); $q = "$([Console]::ReadLine())".Trim(); [Console]::Write("$E[?25l")
            }
            if (-not $q) { return }
            $hits = @($script:PnpAll | Where-Object { "$($_.FriendlyName) $($_.InstanceId)" -like "*$q*" } | Sort-Object Class, FriendlyName | Select-Object -First 40)
            $sel = Select-Item "devices matching '$q'" $hits { param($x) "[$($x.Class)] $($x.FriendlyName)" }
        }
    }
    if (-not $sel) { return }
    $from = $Report.Count
    Invoke-Probe "deep $Target" {
        switch ($Target) {
            'cpu' { Deep-CPU } 'ram' { Deep-RAM } 'board' { Deep-Board } 'gpu' { Deep-GPU $sel } 'monitor' { Deep-Monitor $sel }
            'disk' { Deep-Disk $sel } 'net' { Deep-Net $sel } 'usb' { Deep-USB $sel } 'any' { Deep-Any $sel }
        }
    }
    $file = Join-Path $OutDir ("Hardware-Deep-{0}-{1}.txt" -f $Target, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    try { (@("nn8t // DEEP SCAN ($Target)", 'Copyright (c) 2026 nn8t. All rights reserved.', "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')") + (Get-PlainReport $from)) | Set-Content -LiteralPath $file -Encoding UTF8 } catch { $file = $null }
    $script:LastDeepFile = $file
    if ($Interactive -and $file) { [Console]::WriteLine(); [Console]::WriteLine("$Margin$C_Ok$G_DOT deep report saved:$C_Text $file$R") }
    $file
}

function Show-DeepMenu {
    while ($true) {
        [Console]::WriteLine()
        [Console]::WriteLine("$Margin$C_Pink$G_BAR$C_White DEEP SCAN$C_Dim  -  pick a part, get everything about it$R")
        $rows = @(@('1', 'CPU', '2', 'RAM', '3', 'GPU'), @('4', 'Monitor', '5', 'Storage (SSD/HDD)', '6', 'Motherboard & firmware'), @('7', 'Network adapter', '8', 'USB device', '9', 'Any device (search)'))
        foreach ($mr in $rows) {
            [Console]::WriteLine(("$Margin   $C_Ok[{0}]$C_Text {1,-18}$C_Ok[{2}]$C_Text {3,-22}$C_Ok[{4}]$C_Text {5}$R" -f $mr[0], $mr[1], $mr[2], $mr[3], $mr[4], $mr[5]))
        }
        [Console]::WriteLine("$Margin   $C_Dim[Q] back$R")
        [Console]::Write("$Margin$C_Pink" + 'nn8t' + "$C_Dim@$C_Cyan" + 'deep' + $C_Dim + ':~$ ' + "$R$E[?25h")
        $k = [string][Console]::ReadKey($true).Key; [Console]::Write("$E[?25l")
        $map = @{ D1 = 'cpu'; D2 = 'ram'; D3 = 'gpu'; D4 = 'monitor'; D5 = 'disk'; D6 = 'board'; D7 = 'net'; D8 = 'usb'; D9 = 'any'
            NumPad1 = 'cpu'; NumPad2 = 'ram'; NumPad3 = 'gpu'; NumPad4 = 'monitor'; NumPad5 = 'disk'; NumPad6 = 'board'; NumPad7 = 'net'; NumPad8 = 'usb'; NumPad9 = 'any' }
        if ($k -in 'Q', 'Escape', 'Backspace') { [Console]::WriteLine("${C_Dim}back$R"); return }
        if ($map.ContainsKey($k)) { [Console]::WriteLine("$C_Ok$($map[$k])$R"); $null = Invoke-Deep $map[$k] } else { [Console]::WriteLine() }
    }
}

# ================================================================== RUNNER
function Invoke-Probe([string]$Label, [scriptblock]$Block) {
    $start = $Report.Count
    if ($Interactive) { [Console]::Write("$Margin$C_Warn[ .. ]$C_Soft scanning $Label...$R") }
    try { & $Block } catch { Note "$Label probe failed: $($_.Exception.Message)" 'bad' }
    if ($Interactive) {
        [Console]::Write("`r$E[2K")
        for ($i = $start; $i -lt $Report.Count; $i++) { Write-Item $Report[$i]; Start-Sleep -Milliseconds 3 }
    }
}

function Show-Live {
    [Console]::Write("$E[2J$E[?25l")
    $exe = Get-SmiExe
    $null = Q Win32_PerfFormattedData_Counters_ProcessorInformation
    $twoCol = $W -ge 104
    while (-not [Console]::KeyAvailable) {
        $sb = New-Object Text.StringBuilder
        [void]$sb.Append("$E[H$Margin$C_Pink$G_BAR$C_White nn8t // LIVE MONITOR  $C_Dim$(Get-Date -Format 'HH:mm:ss')   press any key to return$R$E[K`n$E[K`n")
        $pi = @(Q Win32_PerfFormattedData_Counters_ProcessorInformation | Where-Object { $_.Name -notmatch '_Total' } | Sort-Object { [int](($_.Name -split ',')[1]) })
        $rows = @()
        foreach ($p in $pi) {
            $lp = [int](($p.Name -split ',')[1]); $t = $script:LpType[$lp]; if (-not $t) { $t = '-' }
            $u = [Math]::Min(100, [double]$p.PercentProcessorUtility); $mhz = [int]($p.ProcessorFrequency * $p.PercentProcessorPerformance / 100)
            $rows += ("$C_Soft{0,3} $C_Vio{1}$R " -f $lp, $t) + (Get-BarStr $u 16) + (" $C_Text{0,3:N0}% {1,5}MHz$R" -f $u, $mhz)
        }
        [void]$sb.Append("$Margin$C_Cyan CPU THREADS$R$E[K`n")
        if ($twoCol) {
            $half = [int][Math]::Ceiling($rows.Count / 2)
            for ($i = 0; $i -lt $half; $i++) {
                $right = ''; if ($i + $half -lt $rows.Count) { $right = $rows[$i + $half] }
                [void]$sb.Append("$Margin $($rows[$i])      $right$E[K`n")
            }
        } else { foreach ($row in $rows) { [void]$sb.Append("$Margin $row$E[K`n") } }

        if ($exe) {
            $g = (& $exe --query-gpu=utilization.gpu,temperature.gpu,clocks.gr,clocks.mem,power.draw,memory.used,memory.total,fan.speed --format=csv,noheader,nounits 2>$null | Select-Object -First 1)
            if ($g) {
                $v = @($g -split ',\s*')
                $vu = 0; if ([double]$v[6] -gt 0) { $vu = 100 * [double]$v[5] / [double]$v[6] }
                [void]$sb.Append("$E[K`n$Margin$C_Cyan GPU$R$E[K`n")
                [void]$sb.Append("$Margin   load  " + (Get-BarStr ([double]$v[0]) 30) + " $C_Text$($v[0])%   $($v[1])$($DEG)C   fan $($v[7])%   $($v[4]) W$R$E[K`n")
                [void]$sb.Append("$Margin   vram  " + (Get-BarStr $vu 30) + " $C_Text$($v[5]) / $($v[6]) MiB   core $($v[2]) MHz   mem $($v[3]) MHz$R$E[K`n")
            }
        }
        $os = Q Win32_OperatingSystem | Select-Object -First 1
        $tot = $os.TotalVisibleMemorySize * 1KB; $used = $tot - $os.FreePhysicalMemory * 1KB
        [void]$sb.Append("$E[K`n$Margin$C_Cyan MEMORY / DISK / NETWORK$R$E[K`n")
        [void]$sb.Append("$Margin   ram   " + (Get-BarStr (100 * $used / $tot) 30) + " $C_Text$(Format-Bytes $used) / $(Format-Bytes $tot)$R$E[K`n")
        $dk = Q Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" | Select-Object -First 1
        if ($dk) { [void]$sb.Append("$Margin   disk  " + (Get-BarStr ([Math]::Min(100, [double]$dk.PercentDiskTime)) 30) + " $C_Text" + ('read {0}/s   write {1}/s' -f (Format-Bytes $dk.DiskReadBytesPersec), (Format-Bytes $dk.DiskWriteBytesPersec)) + "$R$E[K`n") }
        $nis = @(Q Win32_PerfFormattedData_Tcpip_NetworkInterface)
        $rx = ($nis | Measure-Object BytesReceivedPersec -Sum).Sum; $tx = ($nis | Measure-Object BytesSentPersec -Sum).Sum
        [void]$sb.Append("$Margin   net   $C_Text" + ('down {0:N2} Mbps   up {1:N2} Mbps' -f ($rx * 8 / 1e6), ($tx * 8 / 1e6)) + "$R$E[K`n$E[J")
        [Console]::Write($sb.ToString())
        for ($i = 0; $i -lt 10 -and -not [Console]::KeyAvailable; $i++) { Start-Sleep -Milliseconds 100 }
    }
    [void][Console]::ReadKey($true)
    [Console]::Write("$E[2J$E[H")
}

# ================================================================== MAIN
$probes = @(
    @('device tree', { Probe-Init }),
    @('system & firmware', { Probe-System }),
    @('processor', { Probe-CPU }),
    @('memory', { Probe-Memory }),
    @('graphics', { Probe-GPU }),
    @('displays', { Probe-Displays }),
    @('storage', { Probe-Storage }),
    @('PCI express bus', { Probe-Pci }),
    @('network', { Probe-Network }),
    @('peripherals', { Probe-Peripherals }),
    @('operating system', { Probe-OS }),
    @('sensors', { Probe-Sensors }),
    @('findings', { Probe-Findings })
)

try {
    if ($Interactive) {
        [Console]::Write("$E[?25l$E[2J$E[H")
        foreach ($g in 0.9, 0.7, 0.5, 0.35, 0.2, 0.1) { Write-Logo 1 -100 $g; Start-Sleep -Milliseconds 55 }
        for ($hl = -3; $hl -le $LogoW + 3; $hl += 2) { Write-Logo 1 $hl 0; Start-Sleep -Milliseconds 14 }
        Write-Logo 1
        [Console]::Write("$E[9;1H")
        $sub = 'H A R D W A R E   S C A N N E R'
        [Console]::Write((Get-Pad $sub.Length)); Write-Type $sub $C_Cyan 9; [Console]::WriteLine()
        Write-GradLine 52 -Animate
        $tag = "v2.1   $G_DOT   deep hardware report + DNA mode   $G_DOT   read-only"
        [Console]::WriteLine((Get-Pad $tag.Length) + $C_Dim + $tag + $R)
        $crl = "$([char]0x00A9) 2026 nn8t  $G_DOT  all rights reserved"
        [Console]::WriteLine((Get-Pad $crl.Length) + $C_Dim + $crl + $R)
        [Console]::WriteLine()
        if (-not $IsAdmin) { [Console]::WriteLine("$Margin$C_Warn$G_DOT not running as admin - disk health, TPM and some firmware data will be missing$R") }
    }

    $file = $null
    $script:InitDone = $false
    function Invoke-FullScan {
        $from = $Report.Count
        foreach ($p in $probes) { Invoke-Probe $p[0] $p[1] }
        $script:InitDone = $true
        $out = Join-Path $OutDir ("Hardware-Report-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmm'))
        $header = @('nn8t // HARDWARE SCANNER report', 'Copyright (c) 2026 nn8t. All rights reserved.', "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", "Computer : $env:COMPUTERNAME", "Admin    : $IsAdmin")
        try { ($header + (Get-PlainReport $from)) | Set-Content -LiteralPath $out -Encoding UTF8 } catch { $out = $null }
        $out
    }

    if (-not $Interactive) {
        if ($Deep) { Invoke-Deep $Deep.ToLower() } else { Invoke-FullScan }
        return
    }

    # first choice: full scan or deep scan of one part
    [Console]::WriteLine("$Margin$C_Ok[ENTER]$C_Text full system scan     $C_Pink[D]$C_Text deep scan of one part (DNA mode)     $C_Dim[Q]$C_Text quit$R")
    [Console]::Write("$Margin$C_Pink" + 'nn8t' + "$C_Dim@$C_Cyan" + 'scanner' + $C_Dim + ':~$ ' + "$R$E[?25h")
    $k0 = [string][Console]::ReadKey($true).Key; [Console]::Write("$E[?25l")
    if ($k0 -in 'Q', 'Escape') { [Console]::WriteLine("${C_Dim}quit$R"); return }
    if ($k0 -eq 'D') { [Console]::WriteLine("${C_Pink}deep$R"); Show-DeepMenu }
    else {
        [Console]::WriteLine("${C_Ok}full scan$R")
        $file = Invoke-FullScan
        [Console]::WriteLine()
        if ($file) { [Console]::WriteLine("$Margin$C_Ok$G_DOT report saved:$C_Text $file$R") }
    }

    while ($true) {
        [Console]::WriteLine()
        $full = if ($file) { '' } else { "$C_Ok[F]$C_Text full scan    " }
        $open = if ($file -or $script:LastDeepFile) { "$C_Cyan[O]$C_Text open report    " } else { '' }
        [Console]::WriteLine("$Margin$full$C_Pink[D]$C_Text deep scan    $C_Ok[L]$C_Text live monitor    $open$C_Dim[Q]$C_Text quit$R")
        [Console]::Write("$Margin$C_Pink" + 'nn8t' + "$C_Dim@$C_Cyan" + 'scanner' + $C_Dim + ':~$ ' + "$R$E[?25h")
        $k = [string][Console]::ReadKey($true).Key
        [Console]::Write("$E[?25l")
        if ($k -eq 'L') { [Console]::WriteLine("${C_Ok}live$R"); Show-Live; Write-Logo 1; [Console]::Write("$E[9;1H"); [Console]::WriteLine() }
        elseif ($k -eq 'D') { [Console]::WriteLine("${C_Pink}deep$R"); Show-DeepMenu }
        elseif ($k -eq 'F' -and -not $file) {
            [Console]::WriteLine("${C_Ok}full scan$R"); $file = Invoke-FullScan
            if ($file) { [Console]::WriteLine(); [Console]::WriteLine("$Margin$C_Ok$G_DOT report saved:$C_Text $file$R") }
        }
        elseif ($k -eq 'O' -and ($file -or $script:LastDeepFile)) {
            $target = $script:LastDeepFile; if (-not $target) { $target = $file }
            [Console]::WriteLine("${C_Cyan}open$R"); Start-Process notepad.exe -ArgumentList "`"$target`""
        }
        elseif ($k -in 'Q', 'Escape') { [Console]::WriteLine("${C_Dim}quit$R"); break }
        else { [Console]::WriteLine() }
    }} finally {
    if ($Interactive) { [Console]::Write("$R$E[?25h") }
}
