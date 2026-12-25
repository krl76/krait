rule Krait_Miner_XMRig_Config
{
    meta:
        description = "Detects XMRig and Stratum cryptocurrency miner configuration files via protocol URL and miner-specific keys"
        severity = 85
        critical = false
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://github.com/krl76/krait"
        date = "2026-12-25"
    strings:
        $proto1 = "stratum+tcp://" ascii
        $proto2 = "stratum+ssl://" ascii
        $proto3 = "stratum2+tcp://" ascii
        $proto4 = "stratum2+ssl://" ascii
        $cfg1 = "\"donate-level\"" ascii
        $cfg2 = "\"randomx\"" ascii
        $cfg3 = "\"cryptonight\"" ascii
        $cfg4 = "\"keepalive\"" ascii
        $cfg5 = "\"algo\"" ascii
        $target1 = "\"pools\"" ascii
        $target2 = "\"url\"" ascii
        $target3 = "\"user\"" ascii
        $target4 = "\"rig-id\"" ascii
        $target5 = "supportxmr.com" ascii
        $target6 = "nanopool.org" ascii
        $target7 = "minexmr.com" ascii
        $target8 = "hashvault.pro" ascii
    condition:
        filesize < 10MB and
        any of ($proto*) and
        any of ($cfg*) and
        2 of ($target*)
}

rule Krait_Miner_Stratum_Cli
{
    meta:
        description = "Detects XMRig and Stratum command-line miner invocations combining pool URLs with mining flags"
        severity = 80
        critical = false
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://github.com/krl76/krait"
        date = "2026-12-25"
    strings:
        $proto1 = "stratum+tcp://" ascii
        $proto2 = "stratum+ssl://" ascii
        $proto3 = "stratum2+tcp://" ascii
        $proto4 = "stratum2+ssl://" ascii
        $flag1 = "--donate-level" ascii
        $flag2 = "--coin monero" ascii
        $flag3 = "--algo=rx/" ascii
        $flag4 = "--algo rx/" ascii
        $flag5 = "--algo=cn/" ascii
        $flag6 = "--cpu-max-threads-hint" ascii
        $flag7 = "--max-cpu-usage" ascii
        $flag8 = "--randomx-" ascii
        $exec1 = "--opencl" ascii
        $exec2 = "--cuda" ascii
        $exec3 = "--background" ascii
        $exec4 = "--url=" ascii
        $exec5 = "--pool=" ascii
        $exec6 = "--user=" ascii
    condition:
        filesize < 10MB and
        any of ($proto*) and
        (2 of ($flag*) or (any of ($flag*) and any of ($exec*)))
}
