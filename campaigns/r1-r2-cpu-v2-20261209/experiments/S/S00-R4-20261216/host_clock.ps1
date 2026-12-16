# Read-only Windows clock sampler. No network, workload or Azure calls.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Directory,
    [ValidateRange(1,604800)][int]$Seconds=21600,
    [ValidateRange(100,500)][int]$PeriodMs=250
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class HostClock {
    [DllImport("kernel32.dll")] public static extern ulong GetTickCount64();
    [DllImport("kernel32.dll")] public static extern void GetSystemTimePreciseAsFileTime(out long utc);
    [DllImport("kernel32.dll",SetLastError=true)] public static extern bool QueryUnbiasedInterruptTime(out ulong ticks);
    public static void Publish(string src,string dest) { System.IO.File.Replace(src,dest,null); }
    public static long[] Read() {
        long a=(long)GetTickCount64();
        long utc;
        ulong unbiased;
        GetSystemTimePreciseAsFileTime(out utc);
        if (!QueryUnbiasedInterruptTime(out unbiased)) throw new InvalidOperationException("unbiased read failed");
        long b=(long)GetTickCount64();
        return new long[]{(utc-116444736000000000L)*100L, a*1000000L, (long)unbiased*100L, (b-a)*1000000L};
    }
}
"@
$dir=[IO.Path]::GetFullPath($Directory)
if (Test-Path -LiteralPath $dir) {throw 'Use a fresh private clock directory.'}
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
$channel=[Guid]::NewGuid().ToString('N')
$utf8=New-Object System.Text.UTF8Encoding($false)
$samplePath=Join-Path $dir 'clock.json'
$next=Join-Path $dir 'next.tmp'
$raw=New-Object System.IO.StreamWriter((Join-Path $dir 'samples.csv'),$false,$utf8)
$raw.AutoFlush=$true
$raw.WriteLine('seq,utc_ns,tick_ns,active_ns,span_ns,delta_ns,suspend_ns,gap_ns,fault')
$i=0
$fault=''
$start=[HostClock]::Read()
$previous=$start
$peak=[long]0
$meta=@{source='win-precise-tick64-v1';pid=$PID;channel=$channel;seconds=$Seconds;period_ms=$PeriodMs;sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLowerInvariant()}
[IO.File]::WriteAllText((Join-Path $dir 'meta.json'),($meta|ConvertTo-Json -Compress),$utf8)
try {
    do {
        $p=if ($i -eq 0) {$start} else {[HostClock]::Read()}
        $wall=$p[0]-$start[0]
        $boot=$p[1]-$start[1]
        $delta=$wall-$boot
        $gap=[Math]::Max(($p[0]-$previous[0]),($p[1]-$previous[1]))
        $suspended=$boot-($p[2]-$start[2])
        $peak=[Math]::Max($peak,[Math]::Abs($delta))
        if (-not $fault) {
            if ($p[0] -lt $previous[0] -or $p[1] -lt $previous[1] -or $p[2] -lt $previous[2] -or $peak -gt 5000000000L) {$fault='clock'}
            elseif ([Math]::Abs($suspended) -gt 1000000000L) {$fault='suspend'}
            elseif ($gap -gt 5000000000L) {$fault='unsupervised'}
            elseif ($p[3] -gt 50000000L) {$fault='read_latency'}
        }
        $row=@{source=$meta.source;channel=$channel;seq=$i;utc_ns=$p[0];tick_ns=$p[1];active_ns=$p[2];span_ns=$p[3];fault=$fault}
        $raw.WriteLine((@($i,$p[0],$p[1],$p[2],$p[3],$delta,$suspended,$gap,$fault) -join ','))
        [IO.File]::WriteAllText($next,($row|ConvertTo-Json -Compress),$utf8)
        if ($i -eq 0) {[IO.File]::Move($next,$samplePath)}
        else {
            for ($retry=0; ;$retry++) {
                try {[HostClock]::Publish($next,$samplePath);break}
                catch {
                    if ($retry -ge 30) {throw}
                    Start-Sleep -Milliseconds 10
                }
            }
        }
        $previous=$p
        $i++
        if ([Math]::Min($wall,$boot) -ge ($Seconds*1000000000L)) {break}
        Start-Sleep -Milliseconds $PeriodMs
    } while ([Math]::Max($wall,$boot) -lt (($Seconds+60)*1000000000L))
} finally {$raw.Dispose()}
$end=@{samples=$i;peak_ns=$peak;fault=$fault;wall_ns=$wall;boot_ns=$boot;channel=$channel}
[IO.File]::WriteAllText((Join-Path $dir 'end.json'),($end|ConvertTo-Json -Compress),$utf8)
if ($fault) {exit 1}
