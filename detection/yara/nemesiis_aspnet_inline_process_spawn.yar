/*
  Detects the GENERAL technique behind CVE-2026-142748 (and any similar
  ASP.NET compile-time code-injection RCE), not just one PoC's literal
  strings: VB.NET/C# that reads a command from an inbound HTTP header or
  query string and spawns a process with it. This is what a real attacker's
  custom payload looks like (not the public PoC's harmless marker), so it is
  the rule that matters for actual intrusions rather than script-kiddie
  reuse of a known tool.

  Where to run it:
    - On disk: C:\Windows\Microsoft.NET\Framework*\v4.0.30319\Temporary ASP.NET Files\
      (compiled .dll / generated .cs / .vb source the ASP.NET runtime leaves behind)
    - In memory: against a process dump of w3wp.exe (e.g. via Sysinternals
      procdump + `yara nemesiis_aspnet_inline_process_spawn.yar dump.dmp`,
      or a live EDR memory-scan feature that supports custom YARA)
  ascii/wide: .NET source compiles into IL where string literals are stored
  as UTF-16 in the loaded module and in process memory, so both modifiers
  are needed to catch it on disk (ascii, source) and in memory (wide).
*/
rule NemesIIS_Style_ASPNET_Inline_Process_Spawn
{
    meta:
        description = "ASP.NET code (source, compiled temp assembly, or in w3wp.exe memory) that spawns a process using data taken from the current HTTP request - generic IIS webshell/RCE indicator, not tied to one CVE's literal marker"
        cve = "CVE-2026-142748"
        author = "Angel (validacion NemesIIS)"
        date = "2026-12-11"
        severity = "critical"

    strings:
        $spawn1 = "Diagnostics.Process.Start" ascii wide
        $spawn2 = "ProcessStartInfo" ascii wide
        $spawn3 = "System.Diagnostics.Process" ascii wide
        $ctx1   = "HttpContext.Current.Request.Headers" ascii wide
        $ctx2   = "HttpContext.Current.Request.QueryString" ascii wide
        $ctx3   = "HttpContext.Current.Request.Form" ascii wide
        $shell_off = "UseShellExecute" ascii wide
        $cmd_exe   = /\bcmd(\.exe)?\b/ ascii wide

    condition:
        1 of ($spawn1, $spawn2, $spawn3)
        and 1 of ($ctx1, $ctx2, $ctx3)
        and ($shell_off or $cmd_exe)
}

rule NemesIIS_Style_ASPNET_Compiletime_Injection_Source
{
    meta:
        description = "Source-level markers of the CVE-2026-142748 compile-time injection technique itself (the '#ExternalSource' override + 'Shared Sub New' constructor trick), independent of payload content"
        cve = "CVE-2026-142748"
        author = "Angel (validacion NemesIIS)"
        date = "2026-12-11"
        severity = "high"

    strings:
        $a = "#ExternalSource" ascii
        $b = "Shared Sub New" ascii wide
        $c = /#If\s+P\s*=\s*0/ ascii
        $d = /#Const\s+P\s*=\s*1/ ascii

    condition:
        $a and $b and 1 of ($c, $d)
}
