rule Krait_Script_Defender_Tampering
{
    meta:
        description = "Detects PowerShell commands that disable Windows Defender protections or add exclusions"
        severity = 85
        critical = false
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://github.com/krl76/krait"
        date = "2026-12-25"
    strings:
        $cmd1 = "Add-MpPreference" ascii wide nocase
        $cmd2 = "Set-MpPreference" ascii wide nocase
        $arg1 = "-ExclusionPath" ascii wide nocase
        $arg2 = "-ExclusionProcess" ascii wide nocase
        $arg3 = "-ExclusionExtension" ascii wide nocase
        $arg4 = "-DisableRealtimeMonitoring" ascii wide nocase
        $arg5 = "-DisableBehaviorMonitoring" ascii wide nocase
        $arg6 = "-DisableIOAVProtection" ascii wide nocase
        $arg7 = "-DisableScriptScanning" ascii wide nocase
        $arg8 = "MAPSReporting" ascii wide nocase
    condition:
        filesize < 5MB and
        any of ($cmd*) and
        any of ($arg*)
}

rule Krait_Script_Hidden_Encoded_PS
{
    meta:
        description = "Detects hidden PowerShell invocations executing Base64-encoded commands"
        severity = 75
        critical = false
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://github.com/krl76/krait"
        date = "2026-12-25"
    strings:
        $ps1 = "powershell" ascii wide nocase
        $ps2 = "pwsh" ascii wide nocase
        $hid1 = "-WindowStyle Hidden" ascii wide nocase
        $hid2 = "-w hidden" ascii wide nocase
        $hid3 = "-window hidden" ascii wide nocase
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $enc3 = " -e JAB" ascii wide nocase
        $enc4 = " -e SQB" ascii wide nocase
        $enc5 = " -e cgB" ascii wide nocase
    condition:
        filesize < 5MB and
        any of ($ps*) and
        any of ($hid*) and
        any of ($enc*)
}

rule Krait_Script_Curl_Pipe_Shell
{
    meta:
        description = "Detects high-signal obfuscated remote dropper pipelines piping curl or wget downloads through base64 decoding, raw IPs, or dropper indicators into a shell"
        severity = 70
        critical = false
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://github.com/krl76/krait"
        date = "2026-12-25"
    strings:
        $b64_curl = /curl\s{1,4}[^\n|]{0,80}https?:\/\/[^\s|;]{4,160}\s{0,4}\|\s{0,4}base64\s{1,4}(-d|--decode)\s{0,4}\|\s{0,4}(ba|z|da)?sh\b/ ascii
        $b64_wget = /wget\s{1,4}[^\n|]{0,80}https?:\/\/[^\s|;]{4,160}\s{0,4}\|\s{0,4}base64\s{1,4}(-d|--decode)\s{0,4}\|\s{0,4}(ba|z|da)?sh\b/ ascii
        $rawip_curl = /curl\s{1,4}[^\n|]{0,80}https?:\/\/(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?\/[^\s|;]{1,160}\s{0,4}\|\s{0,4}(ba|z|da)?sh\b/ ascii
        $rawip_wget = /wget\s{1,4}[^\n|]{0,80}https?:\/\/(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?\/[^\s|;]{1,160}\s{0,4}\|\s{0,4}(ba|z|da)?sh\b/ ascii
        $drop_curl = /curl\s{1,4}[^\n|]{0,80}https?:\/\/[^\s|;]{4,160}\s{0,4}\|\s{0,4}(ba|z|da)?sh\b/ ascii
        $drop_wget = /wget\s{1,4}[^\n|]{0,80}https?:\/\/[^\s|;]{4,160}\s{0,4}\|\s{0,4}(ba|z|da)?sh\b/ ascii
        $high1 = "/dev/tcp/" ascii
        $high2 = "chmod +x /tmp/" ascii
        $high3 = "--insecure" ascii
    condition:
        filesize < 5MB and
        (
            any of ($b64_*) or
            any of ($rawip_*) or
            (any of ($drop_*) and $high1) or
            (any of ($drop_*) and $high2 and $high3)
        )
}
