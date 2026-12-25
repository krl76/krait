rule Krait_Persistence_WMI_EventConsumer
{
    meta:
        description = "Detects WMI permanent event consumer persistence binding event filters to command or script execution"
        severity = 85
        critical = false
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://github.com/krl76/krait"
        date = "2026-12-25"
    strings:
        $filter = "__EventFilter" ascii wide
        $cons1 = "CommandLineEventConsumer" ascii wide
        $cons2 = "ActiveScriptEventConsumer" ascii wide
        $binding = "__FilterToConsumerBinding" ascii wide
    condition:
        filesize < 5MB and
        $filter and
        any of ($cons*) and
        $binding
}

rule Krait_Persistence_Hosts_AV_Sinkhole
{
    meta:
        description = "Detects hosts file tampering that redirects multiple security vendor domains to loopback or null addresses"
        severity = 80
        critical = false
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://github.com/krl76/krait"
        date = "2026-12-25"
    strings:
        $lh1 = "0.0.0.0" ascii
        $lh2 = "127.0.0.1" ascii
        $av1 = "virustotal.com" ascii nocase
        $av2 = "malwarebytes.com" ascii nocase
        $av3 = "avast.com" ascii nocase
        $av4 = "kaspersky.com" ascii nocase
        $av5 = "bitdefender.com" ascii nocase
        $av6 = "eset.com" ascii nocase
        $av7 = "norton.com" ascii nocase
        $av8 = "symantec.com" ascii nocase
        $av9 = "mcafee.com" ascii nocase
        $av10 = "windowsupdate.com" ascii nocase
        $av11 = "securitycenter.windows.com" ascii nocase
        $av12 = "defender.microsoft.com" ascii nocase
    condition:
        filesize < 2MB and
        3 of ($av*) and
        (#lh1 + #lh2) >= 3
}
